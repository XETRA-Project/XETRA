#!/usr/bin/env python3
"""XETRA 복제 서버 설치기 (docs/SHADOW.md 5절)

조사 → 계획 → 점검 (읽기만, 서버에는 아무것도 바꾸지 않음)
  survey  서비스 nginx와 컨테이너(또는 compose 파일)를 읽어 조사서(JSON)를 만듦
  plan    조사서로 복제 계획서(JSON)를 만듦. 문지기(shadow/front)도 이 파일을 읽음
  check   복제 계획서를 검사해 문제(error)·확인할 것(warn)을 알려 줌. error가 있으면 끝 코드 1
적용 → 확인 → 지우기 (돌고 있는 서비스만)
  apply   복제 서버·문지기를 띄우고, 서비스 nginx를 문지기망에 붙이고, 분기 설정을 넣어 다시 읽힘. 이어서 verify
  verify  자동 확인: 문지기 상태, 열쇠 유무에 따른 길, 첫 화면 같음, 토큰 바꿔 끼우기, 복제 토큰이 진짜에서 통하는지, 격리
          적용 중 오류나 확인 실패(경고는 아님)가 나면 자동으로 지움 (--keep 이면 남김)
  remove  분기 설정 빼고, 문지기망에서 떼고, 복제 서버·문지기·복제 저장소를 지움

예:
  python3 shadow/installer.py survey --nginx <nginx 컨테이너> --out survey.json
  python3 shadow/installer.py survey --compose compose.yaml --target crapi-web --out survey.json
  python3 shadow/installer.py plan --survey survey.json --login shadow/login/juice-shop.json --out plan.json
  python3 shadow/installer.py check --plan plan.json --survey survey.json
  python3 shadow/installer.py apply --plan plan.json --survey survey.json
  python3 shadow/installer.py verify --target juice-shop
  python3 shadow/installer.py remove --target juice-shop

원칙 (docs/SHADOW.md 5-3)
  - 파이썬 기본 기능과 docker 명령만 씀. XETRA 본체 코드에 기대지 않음
  - 단계 사이는 파일로만 주고받음. 운영자에게 묻는 일은 이 도구 밖(나중에 XETRA 설치기 화면)
  - 환경 변수 값·비밀번호는 조사서·계획서에 적지 않음 (이름만)
  - LLM을 쓰지 않음. 고정 규칙만
"""

import argparse
import datetime
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time

VERSION = 2

# 공격자에게 보일 수 있는 이름에 쓰지 않을 단어 (docs/SHADOW.md 3절)
BANNED_WORDS = ("shadow", "decoy", "replica", "honey", "bait", "trap", "fake",
                "xetra", "clone", "mirror", "sandbox", "canary")
# 비밀값으로 보이는 환경 변수 이름 → 복제 서버에서는 새 값으로 (값이 비어 있으면 그대로)
SECRET_NAME = re.compile(r"(PASS(WORD|WD)?|SECRET|TOKEN|PRIVATE|CREDENTIAL|SALT|(^|_)(API_)?KEY$|(^|_)KEY_?(PASS|SECRET))", re.I)
NOT_SECRET_NAME = re.compile(r"_(TYPE|ALIAS|FILE|PATH|DIR|ENABLED|NAME|URL|HOST|PORT|ALG|ALGORITHM)$", re.I)
REPLICA_SUFFIX = "-b"
FRONT_NAME = "b-front"
NET_REPLICA, NET_FRONT = "net-b", "net-f"
SUBNET_POOL = ipaddress.ip_network("10.250.0.0/16")
IGNORE_UPSTREAM_PREFIX = "xetra_"
NGINX_MIN = (1, 27, 3)                 # upstream 의 server ... resolve (shadow/templates/b_http.conf)
MAX_HEADER_SLOTS = 4                   # shadow/front/front.js 의 header0~3
RESERVED_HEADERS = ("host", "cookie", "connection", "upgrade", "x-forwarded-for")      # XETRA가 만든 upstream (복제 서버 쪽으로 넘기는 것)
# 복제 서버로 보내는 기준 (계획서 route 칸, docs/SHADOW.md 2-6)
#   request: 가짜 열쇠를 든 요청만 (route 칸이 없는 예전 계획서도 이것)
#   source : 열쇠를 머리글·쿠키에 넣어 쓴 출처(source_var 값)의 다음 요청까지. idle_s 동안 요청이 없거나
#            마지막 열쇠 사용 뒤 max_s가 지나면 표시를 지움
ROUTE_MODES = ("request", "source")
ROUTE_DEFAULT = {"mode": "source", "source_var": "remote_addr", "idle_s": 900, "max_s": 10800}
SRC_STATUS = "http://127.0.0.1:18081"   # 서비스 nginx 컨테이너 안에서만 열리는 출처 표시 상태·지우기 주소
STATIC_EXT = re.compile(r"\.(conf|ya?ml|json|ini|toml|html?|css|js|png|jpe?g|gif|svg|ico|txt)$", re.I)


# ───────────────────────── 공통 ─────────────────────────

def run(cmd, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    if r.returncode != 0:
        raise SystemExit("명령 실패: %s\n%s" % (" ".join(cmd), r.stderr.strip()[:500]))
    return r.stdout


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save(obj, path):
    if path in (None, "-"):
        json.dump(obj, sys.stdout, ensure_ascii=False, indent=2)
        print()
        return
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")


# ───────────────────────── nginx 설정 읽기 ─────────────────────────

def strip_comments(text):
    out = []
    for line in text.splitlines():
        q = None
        for i, ch in enumerate(line):
            if ch in "'\"":
                q = None if q == ch else (q or ch)
            elif ch == "#" and q is None:
                line = line[:i]
                break
        out.append(line)
    return "\n".join(out)


def parse_nginx(text):
    """upstream 블록과 proxy_pass 주소를 읽음."""
    text = strip_comments(text)
    upstreams = {}
    for m in re.finditer(r"\bupstream\s+([^\s{]+)\s*\{([^}]*)\}", text):
        upstreams[m.group(1)] = re.findall(r"\bserver\s+([^\s;]+)", m.group(2))
    passes = [p.strip() for p in re.findall(r"\bproxy_pass\s+([^;]+);", text)]
    return upstreams, passes


def split_hostport(hp, default_port):
    hp = hp.split("/", 1)[0]
    if ":" in hp:
        h, p = hp.rsplit(":", 1)
        if p.isdigit():
            return h, int(p)
    return hp, default_port


def proxy_targets(text):
    """서비스 nginx가 요청을 넘기는 곳 (host, port, 어디서 읽었나). XETRA upstream은 뺌."""
    upstreams, passes = parse_nginx(text)
    found = []
    for url in passes:
        m = re.match(r"(https?)://([^/$\s]+)", url)
        if not m:
            continue
        default = 443 if m.group(1) == "https" else 80
        host = m.group(2)
        if host.startswith(IGNORE_UPSTREAM_PREFIX):
            continue
        if host in upstreams:
            for srv in upstreams[host]:
                h, p = split_hostport(srv, default)
                found.append({"host": h, "port": p, "via": "upstream %s" % host})
        else:
            h, p = split_hostport(host, default)
            found.append({"host": h, "port": p, "via": "proxy_pass"})
    uniq, seen = [], set()
    for t in found:
        k = (t["host"], t["port"])
        if k not in seen:
            seen.add(k)
            uniq.append(t)
    return uniq


# ───────────────────────── 조사: 서비스 기록 만들기 ─────────────────────────
# 서비스 기록(내부용)은 값까지 들고 있지만, 조사서에 쓸 때는 이름만 남김 (public_record)

def record_from_inspect(c):
    labels = c["Config"].get("Labels") or {}
    name = labels.get("com.docker.compose.service") or c["Name"].lstrip("/")
    env = dict(e.split("=", 1) if "=" in e else (e, "") for e in (c["Config"].get("Env") or []))
    nets = {}
    for n, v in (c["NetworkSettings"].get("Networks") or {}).items():
        nets[n] = sorted(set((v.get("Aliases") or []) + (v.get("DNSNames") or [])))
    ports = [p for p, binds in (c["NetworkSettings"].get("Ports") or {}).items() if binds]
    hc = c["HostConfig"]
    deps = [d.split(":")[0] for d in labels.get("com.docker.compose.depends_on", "").split(",") if d]
    return {
        "name": name,
        "container": c["Name"].lstrip("/"),
        "project": labels.get("com.docker.compose.project"),
        "image": c["Config"].get("Image"),
        "image_id": c.get("Image"),
        "command": c["Config"].get("Cmd"),
        "entrypoint": c["Config"].get("Entrypoint"),
        "user": c["Config"].get("User") or None,
        "env": env,
        "env_files": [],
        "networks": nets,
        "mounts": [{"type": m.get("Type"), "source": m.get("Source") or m.get("Name"),
                    "target": m.get("Destination"), "rw": bool(m.get("RW"))}
                   for m in (c.get("Mounts") or [])],
        "published_ports": ports,
        "depends_on": deps,
        "network_mode": hc.get("NetworkMode") or "",
        "privileged": bool(hc.get("Privileged")),
        "cap_add": hc.get("CapAdd") or [],
        "healthcheck": c["Config"].get("Healthcheck") or None,
        "built": False,
    }


def record_from_compose(name, s, top):
    env = s.get("environment") or {}
    if isinstance(env, list):
        env = dict(e.split("=", 1) if "=" in e else (e, "") for e in env)
    env = {k: ("" if v is None else str(v)) for k, v in env.items()}
    mounts = []
    for v in s.get("volumes") or []:
        mounts.append({"type": v.get("type"), "source": v.get("source"), "target": v.get("target"),
                       "rw": not v.get("read_only", False)})
    for kind in ("configs", "secrets"):
        for v in s.get(kind) or []:
            src = (top.get(kind) or {}).get(v.get("source"), {})
            mounts.append({"type": kind[:-1], "source": src.get("file") or v.get("source"),
                           "target": v.get("target") or "/run/secrets/%s" % v.get("source"), "rw": False})
    nets = s.get("networks") or {}
    return {
        "name": name,
        "container": s.get("container_name"),
        "project": None,
        "image": s.get("image"),
        "image_id": None,
        "command": s.get("command"),
        "entrypoint": s.get("entrypoint"),
        "user": s.get("user"),
        "env": env,
        "env_files": [e.get("path") if isinstance(e, dict) else e for e in (s.get("env_file") or [])],
        "networks": {n: [name] + list(((nets.get(n) or {}).get("aliases")) or []) for n in nets},
        "mounts": mounts,
        "published_ports": ["%s" % p.get("target") for p in (s.get("ports") or []) if p.get("published")],
        "depends_on": list((s.get("depends_on") or {}).keys()),
        "network_mode": s.get("network_mode") or "",
        "privileged": bool(s.get("privileged")),
        "cap_add": s.get("cap_add") or [],
        "healthcheck": s.get("healthcheck") or None,
        "built": bool(s.get("build")),
    }


def networks_in_use():
    ids = run(["docker", "network", "ls", "-q"]).split()
    if not ids:
        return []
    out = []
    for n in json.loads(run(["docker", "network", "inspect"] + ids)):
        subnets = [c.get("Subnet") for c in ((n.get("IPAM") or {}).get("Config") or []) if c.get("Subnet")]
        out.append({"name": n["Name"], "subnets": subnets, "internal": bool(n.get("Internal"))})
    return out


def env_refs(value, names):
    """환경 변수 값에 다른 서비스 이름이 주소로 들어 있는가 (예: DB_HOST=crapi-postgres, http://api:8080)"""
    hits = []
    for n in names:
        if re.search(r"(^|[/@\s,=;])" + re.escape(n) + r"($|[:/\s,;])", value):
            hits.append(n)
    return hits


def related_services(target, recs, nginx_name):
    """대상과 같이 복제할 서비스. depends_on·환경 변수 속 주소를 먼저 따라가고,
    그다음 nginx가 붙지 않은 전용 네트워크를 같이 쓰는 서비스를 더함."""
    by = {r["name"]: r for r in recs}
    nginx_nets = set(by[nginx_name]["networks"]) if nginx_name in by else set()
    why = {target: "대상"}

    def ok(n):
        return n in by and n not in why and n != nginx_name and nginx_name not in by[n]["depends_on"]

    def follow(start):
        queue = list(start)
        while queue:
            cur = by[queue.pop(0)]
            cand = [(d, "%s의 depends_on" % cur["name"]) for d in cur["depends_on"]]
            for k, v in cur["env"].items():
                for n in env_refs(v, [x for x in by if x != cur["name"]]):
                    cand.append((n, "%s의 환경 변수 %s" % (cur["name"], k)))
            for n, reason in cand:
                if ok(n):
                    why[n] = reason
                    queue.append(n)

    follow([target])
    while True:
        added = []
        for name in list(why):
            private = [n for n in by[name]["networks"] if n not in nginx_nets]
            for r in recs:
                if ok(r["name"]) and any(n in r["networks"] for n in private):
                    why[r["name"]] = "%s와 전용 네트워크를 같이 씀" % name
                    added.append(r["name"])
        if not added:
            return why
        follow(added)


def is_secret_name(k):
    return bool(SECRET_NAME.search(k)) and not NOT_SECRET_NAME.search(k)


# 이름은 평범해도 값 안에 비밀번호가 든 경우 (예: DATABASE_URL=postgres://app:<비밀번호>@db/app)
# 두 번째 묶음이 비밀번호 자리. 이 자리만 새 값으로 바꾸고 나머지는 그대로 둠
EMBEDDED_SECRET = (
    re.compile(r"([a-z][a-z0-9+.-]*://[^:/@\s]*:)([^@/\s]+)(@)", re.I),                 # scheme://user:pass@host
    re.compile(r"((?:^|[;&?\s])(?:password|passwd|pwd)\s*=\s*)([^;&\s]+)", re.I),       # ...;Password=pass;...
)


def embedded_secrets(v):
    """값 안 비밀번호 자리 [(시작, 끝, 값)], 앞에서부터. 겹치는 것은 앞의 것만"""
    spans = []
    for rx in EMBEDDED_SECRET:
        for m in rx.finditer(v or ""):
            a, b = m.span(2)
            if not any(a < y and x < b for x, y, _ in spans):
                spans.append((a, b, m.group(2)))
    return sorted(spans)


def secret_groups(recs):
    """같은 비밀값을 쓰는 환경 변수 묶음 (값은 적지 않고 묶음 번호만). 묶음마다 같은 새 값을 써야 서로 연결됨.
    값 안에 든 비밀번호도 같은 방식으로 묶음 (URL 속 비밀번호와 DB 비밀번호가 같으면 같은 묶음)"""
    groups, embedded, ids = {}, {}, {}
    for r in recs:
        for k, v in r["env"].items():
            if is_secret_name(k) and v:
                groups.setdefault(r["name"], {})[k] = ids.setdefault(v, "s%d" % (len(ids) + 1))
    for r in recs:
        for k, v in r["env"].items():
            if k in groups.get(r["name"], {}):
                continue
            spans = embedded_secrets(v)
            if spans:
                embedded.setdefault(r["name"], {})[k] = [ids.setdefault(x, "s%d" % (len(ids) + 1)) for _, _, x in spans]
    return groups, embedded


def public_record(r, all_names):
    """조사서에 쓸 모양: 환경 변수는 이름만, 값 대신 '다른 서비스 주소가 들어 있음'만 표시."""
    refs = {}
    outside = []
    for k, v in r["env"].items():
        hit = env_refs(v, [x for x in all_names if x != r["name"]])
        if hit:
            refs[k] = hit
        elif re.search(r"[a-z][a-z0-9+.-]*://", v) and "${" not in v:
            outside.append(k)
    out = {k: v for k, v in r.items() if k != "env"}
    out["env_names"] = sorted(r["env"])
    out["env_empty_names"] = sorted(k for k, v in r["env"].items() if v == "")
    out["env_service_refs"] = refs
    out["env_url_names"] = sorted(outside)
    return out


def survey(args):
    if bool(args.nginx) == bool(args.compose):
        raise SystemExit("--nginx(돌고 있는 서비스) 또는 --compose(파일만) 중 하나를 주세요")
    nginx_text = ""
    if args.nginx:
        nginx_text = run(["docker", "exec", args.nginx, "nginx", "-T"])
        ids = run(["docker", "ps", "-q"]).split()
        insp = json.loads(run(["docker", "inspect"] + ids))
        recs = [record_from_inspect(c) for c in insp]
        me = [r for r in recs if r["container"] == args.nginx or r["name"] == args.nginx]
        if not me:
            raise SystemExit("nginx 컨테이너를 찾지 못함: %s" % args.nginx)
        nginx_name, project = me[0]["name"], me[0]["project"]
        # 같은 compose 프로젝트 안에서만 (다른 프로젝트의 같은 이름 서비스와 섞이지 않게)
        if project:
            recs = [r for r in recs if r["project"] == project]
        vr = subprocess.run(["docker", "exec", args.nginx, "nginx", "-v"], capture_output=True, text=True)
        vm = re.search(r"nginx/(\d+\.\d+\.\d+)", vr.stderr + vr.stdout)
        source = {"mode": "running", "nginx_container": args.nginx, "project": project,
                  "nginx_version": vm.group(1) if vm else None,
                  "nginx_hooks_missing": nginx_hooks_missing(nginx_text)}
    else:
        cmd = ["docker", "compose"]
        for f in args.compose:
            cmd += ["-f", f]
        cmd += ["config", "--no-interpolate", "--format", "json"]
        cfg = json.loads(run(cmd))
        recs = [record_from_compose(n, s, cfg) for n, s in cfg["services"].items()]
        nginx_name = args.nginx_service
        for p in args.nginx_conf or []:
            with open(p, encoding="utf-8") as f:
                nginx_text += f.read() + "\n"
        source = {"mode": "compose", "files": args.compose, "nginx_conf": args.nginx_conf or [],
                  "nginx_service": nginx_name}

    targets = proxy_targets(nginx_text) if nginx_text else []
    names = [r["name"] for r in recs]
    alias_of = {}
    for r in recs:
        for als in r["networks"].values():
            for a in als:
                alias_of.setdefault(a, r["name"])

    if args.target:
        h, p = split_hostport(args.target, None)
        if p is None:
            p = next((t["port"] for t in targets if t["host"] == h), 80)
        target_host, target_port = h, p
    else:
        cands = [t for t in targets if t["host"] in alias_of]
        if len(cands) != 1:
            raise SystemExit("요청을 넘기는 곳이 %d개라 대상을 고를 수 없음. --target 으로 지정: %s"
                             % (len(cands), ", ".join("%s:%s" % (t["host"], t["port"]) for t in targets) or "없음"))
        target_host, target_port = cands[0]["host"], cands[0]["port"]
    target = alias_of.get(target_host)
    if not target:
        raise SystemExit("대상 '%s'에 해당하는 서비스를 찾지 못함 (서비스: %s)" % (target_host, ", ".join(names)))

    why = related_services(target, recs, nginx_name)
    rel_names = list(why)
    groups, embedded = secret_groups([r for r in recs if r["name"] in why])
    doc = {
        "kind": "xetra-replica-survey",
        "version": VERSION,
        "made_at": now(),
        "source": source,
        "nginx": {"service": nginx_name, "proxy_targets": targets},
        "target": {"service": target, "host": target_host, "port": target_port},
        "related": [{"service": n, "why": why[n]} for n in rel_names],
        "services": {r["name"]: public_record(r, names) for r in recs if r["name"] in why},
        "secret_groups": groups,
        "embedded_secret_groups": embedded,
        "networks_in_use": networks_in_use(),
    }
    save(doc, args.out)
    print_survey(doc)


def print_survey(doc):
    t = doc["target"]
    print("[조사] 대상: %s (nginx가 %s:%s 로 넘김)" % (t["service"], t["host"], t["port"]), file=sys.stderr)
    for r in doc["related"]:
        s = doc["services"][r["service"]]
        print("  - %-16s %-50s (%s)" % (r["service"], (s["image"] or "(빌드)")[:50], r["why"]), file=sys.stderr)


# ───────────────────────── 계획 ─────────────────────────

def pick_subnets(in_use, want, fixed=None):
    used = []
    for n in in_use:
        for s in n["subnets"]:
            try:
                used.append(ipaddress.ip_network(s))
            except ValueError:
                pass
    if fixed:
        return fixed
    out = []
    for cand in SUBNET_POOL.subnets(new_prefix=24):
        if any(cand.overlaps(u) for u in used) or any(cand == ipaddress.ip_network(o) for o in out):
            continue
        out.append(str(cand))
        if len(out) == want:
            return out
    raise SystemExit("빈 주소 대역을 찾지 못함 (%s)" % SUBNET_POOL)


def mount_action(m):
    if m["type"] == "tmpfs":
        return "tmpfs"
    if m["type"] in ("volume", "bind") and m["rw"]:
        return "empty"            # 진짜 데이터는 붙이지 않고 빈 저장소로
    return "share_ro"             # 설정·화면 파일: 읽기 전용으로 같이 씀 (운영자 확인)


def plan(args):
    sv = load(args.survey)
    login = load(args.login) if args.login else {}
    target = sv["target"]["service"]
    fixed = args.subnets.split(",") if args.subnets else None
    sub_b, sub_f = pick_subnets(sv["networks_in_use"], 2, fixed)
    groups = sv.get("secret_groups") or {}
    embedded = sv.get("embedded_secret_groups") or {}
    rel_names = [r["service"] for r in sv["related"]]
    services = []
    for r in sv["related"]:
        s = sv["services"][r["service"]]
        services.append({
            "source": s["name"],
            "container": s.get("container"),    # 진짜 컨테이너 (적용 때 환경 변수 값을 읽고, 확인 때 격리 시험 대상)
            "name": s["name"] + REPLICA_SUFFIX,
            "aliases": [s["name"]],          # 복제망 안에서는 진짜와 같은 이름으로 찾게 (설정 안 고쳐도 됨)
            "why": r["why"],
            "image": s["image"],
            "image_id": s.get("image_id"),
            "built": s.get("built", False),
            "command": s.get("command"),
            "entrypoint": s.get("entrypoint"),
            "user": s.get("user"),
            "env": {
                "copy": [k for k in s["env_names"]
                         if k not in groups.get(s["name"], {}) and k not in embedded.get(s["name"], {})],
                # 새 값으로: {이름: 묶음}. 같은 묶음은 같은 새 값 (예: 앱의 DB_PASSWORD = DB의 POSTGRES_PASSWORD)
                "regenerate": groups.get(s["name"], {}),
                # 값 안 비밀번호 자리만 새 값으로: {이름: [묶음, ...]} (예: DATABASE_URL 속 비밀번호 = DB의 POSTGRES_PASSWORD)
                "regenerate_in_value": embedded.get(s["name"], {}),
            },
            "env_files": s.get("env_files") or [],
            "env_url_names": s.get("env_url_names") or [],
            "mounts": [dict(target=m["target"], type=m["type"], action=mount_action(m),
                            **({"source": m["source"]} if mount_action(m) == "share_ro" else {}))
                       for m in s["mounts"]],
            "healthcheck": s.get("healthcheck"),
            # 복제 서버끼리 시작 순서 (진짜의 depends_on 중 같이 복제하는 것만)
            "depends_on": [d + REPLICA_SUFFIX for d in s.get("depends_on") or [] if d in rel_names],
        })
    doc = {
        "kind": "xetra-replica-plan",
        "version": VERSION,
        "made_at": now(),
        "made_from": {"survey": os.path.basename(args.survey), "survey_made_at": sv["made_at"],
                      "source": sv["source"].get("mode")},
        "target": target,
        # 문지기(shadow/front/front.js)가 읽는 칸
        "replica": {"name": target + REPLICA_SUFFIX, "port": sv["target"]["port"]},
        "login": login.get("login"),
        "check": login.get("check"),
        "token_slots": login.get("token_slots") or [],
        # 적용(3단계)이 읽는 칸
        "services": services,
        "networks": {"replica": {"name": NET_REPLICA, "subnet": sub_b},
                     "front": {"name": NET_FRONT, "subnet": sub_f}},
        "front": {"name": FRONT_NAME},
        # 복제 서버로 보내는 기준 (docs/SHADOW.md 2-6)
        "route": plan_route(args),
    }
    save(doc, args.out)
    print("[계획] %s → 복제 %d개 (%s), 복제망 %s, 문지기망 %s, 로그인 %s, 보내는 기준 %s" % (
        target, len(services), ", ".join(s["name"] for s in services), sub_b, sub_f,
        "있음" if doc["login"] else "없음(그대로 넘김)", route_text(doc)), file=sys.stderr)


def plan_route(args):
    mode = getattr(args, "route", None) or ROUTE_DEFAULT["mode"]
    if mode != "source":
        return {"mode": mode}
    return {"mode": "source",
            "source_var": getattr(args, "source_var", None) or ROUTE_DEFAULT["source_var"],
            "idle_s": getattr(args, "idle_s", None) or ROUTE_DEFAULT["idle_s"],
            "max_s": getattr(args, "max_s", None) or ROUTE_DEFAULT["max_s"]}


def route_of(p):
    """계획서의 보내는 기준. route 칸이 없는 예전 계획서는 요청 단위"""
    r = dict(p.get("route") or {"mode": "request"})
    if r.get("mode") == "source":
        for k, v in ROUTE_DEFAULT.items():
            r.setdefault(k, v)
    return r


def route_text(p):
    r = route_of(p)
    if r["mode"] != "source":
        return "요청 단위(열쇠 든 요청만)"
    return "출처 단위($%s, 요청 없으면 %d분, 열쇠 쓴 뒤 최대 %d분)" % (r["source_var"], r["idle_s"] // 60, r["max_s"] // 60)


# ───────────────────────── 점검 ─────────────────────────

def has_banned(name):
    low = (name or "").lower()
    return [w for w in BANNED_WORDS if w in low]


def check_plan(p, sv=None):
    """(level, code, 메시지) 목록. level: error(멈춤) / warn(운영자 확인) / info"""
    out = []
    add = lambda lv, code, msg: out.append({"level": lv, "code": code, "message": msg})
    if p.get("kind") != "xetra-replica-plan":
        add("error", "not_plan", "복제 계획서가 아님")
        return out
    real = (sv or {}).get("services") or {}

    # 이름: 공격자에게 보일 수 있는 이름에 티 나는 단어 금지
    names = [s["name"] for s in p["services"]] + [p["front"]["name"]] + \
            [n["name"] for n in p["networks"].values()]
    for n in names:
        if has_banned(n):
            add("error", "name_banned", "이름 '%s'에 티 나는 단어(%s)" % (n, ", ".join(has_banned(n))))
    if p["replica"]["name"] not in [s["name"] for s in p["services"]]:
        add("error", "replica_missing", "문지기가 넘길 복제 서버 '%s'가 복제 목록에 없음" % p["replica"]["name"])

    for s in p["services"]:
        r = real.get(s["source"], {})
        if not s.get("image") and not s.get("image_id"):
            add("error", "no_image", "%s: 이미지가 없음 (복제할 수 없음)" % s["source"])
        elif s.get("built"):
            add("warn", "built_image", "%s: compose가 직접 빌드하는 서비스. 진짜와 같은 이미지가 서버에 있어야 함" % s["source"])
        elif s.get("image") and "@sha256:" not in s["image"] and not s.get("image_id") and ":" not in s["image"].split("/")[-1]:
            add("warn", "image_unpinned", "%s: 이미지 버전이 고정되지 않음 (%s). 진짜와 다른 버전이 뜰 수 있음" % (s["source"], s["image"]))
        # 탈출 위험: 진짜에 붙은 위험한 설정은 복제하지 않고 멈춤
        if r.get("network_mode") and r["network_mode"] not in ("default", "bridge") and not r["network_mode"].endswith("_default"):
            if r["network_mode"] == "host" or r["network_mode"].startswith(("container:", "service:")):
                add("error", "network_mode", "%s: network_mode=%s 는 격리할 수 없음" % (s["source"], r["network_mode"]))
        if r.get("privileged"):
            add("error", "privileged", "%s: privileged 컨테이너는 격리할 수 없음" % s["source"])
        if r.get("cap_add"):
            add("warn", "cap_add", "%s: 추가 권한(%s)은 복제 서버에 넣지 않음" % (s["source"], ", ".join(r["cap_add"])))
        for m in s["mounts"]:
            if (m.get("source") or "").endswith("docker.sock") or m["target"].endswith("docker.sock"):
                add("error", "docker_sock", "%s: docker.sock 을 붙이면 격리가 깨짐" % s["source"])
            if m["action"] == "share_ro":
                kind = "설정·화면 파일" if STATIC_EXT.search(m["target"] or "") or m["type"] == "config" else "파일·폴더"
                add("warn", "share_ro", "%s: %s %s 를 읽기 전용으로 같이 씀. 비밀값이 없는지 확인" % (s["source"], kind, m["target"]))
            if m["action"] == "empty":
                add("info", "empty_data", "%s: %s 는 빈 저장소로 시작 (진짜 데이터 안 붙임)" % (s["source"], m["target"]))
        # 진짜와 같은 rw 저장소를 붙이는 계획이면 멈춤
        rw_src = {m.get("source") for m in r.get("mounts", []) if m.get("rw")}
        for m in s["mounts"]:
            if m["action"] == "share_ro" and m.get("source") in rw_src:
                add("error", "shared_rw", "%s: 진짜가 쓰는 저장소 %s 를 같이 붙임" % (s["source"], m.get("source")))
        if s["env"].get("regenerate_in_value"):
            add("warn", "env_embedded", "%s: 값 안에 든 비밀번호(%s)는 그 자리만 새 값으로 바뀜 (같은 묶음은 같은 값)" % (
                s["source"], ", ".join("%s(%s)" % (k, ",".join(v)) for k, v in sorted(s["env"]["regenerate_in_value"].items()))))
        if s["env"]["regenerate"]:
            add("warn", "env_regenerate", "%s: 비밀값으로 보이는 환경 변수 %s 는 새 값으로 바뀜 (같은 묶음은 같은 값)" % (
                s["source"], ", ".join("%s(%s)" % kv for kv in sorted(s["env"]["regenerate"].items()))))
        if s.get("env_files"):
            add("warn", "env_files", "%s: env_file %s 는 읽지 않음. 비밀값이 있으면 따로 바꿔야 함" % (s["source"], ", ".join(s["env_files"])))
        if s.get("env_url_names"):
            add("warn", "env_outside", "%s: 바깥 주소가 든 환경 변수 %s 는 복제망에서 끊김" % (s["source"], ", ".join(s["env_url_names"])))

    # 주소 대역: 쓰이는 네트워크와 겹치면 안 됨 (같은 이름의 복제망이 이미 있으면 적용된 것으로 봄)
    in_use = (sv or {}).get("networks_in_use") or []
    for key, n in p["networks"].items():
        net = ipaddress.ip_network(n["subnet"])
        for u in in_use:
            for s in u["subnets"]:
                try:
                    if net.overlaps(ipaddress.ip_network(s)):
                        if u["name"] == n["name"] or u["name"].endswith("_" + n["name"]):
                            add("info", "already_applied", "%s(%s)는 이미 있는 %s 와 같음 (적용된 상태)" % (n["name"], n["subnet"], u["name"]))
                        else:
                            add("error", "subnet_overlap", "%s 주소 대역 %s 가 %s(%s)와 겹침" % (n["name"], n["subnet"], u["name"], s))
                except ValueError:
                    pass

    # 로그인
    if not p.get("login"):
        add("warn", "no_login", "로그인 칸이 없음: 문지기는 토큰을 바꿔 끼우지 않고 그대로 넘김 (3a와 같음)")
    else:
        for k in ("method", "path", "body", "token_path"):
            if not p["login"].get(k):
                add("error", "login_incomplete", "로그인 칸에 %s 가 없음" % k)
        if not p.get("check"):
            add("error", "check_missing", "토큰이 통하는지 확인하는 check 칸이 없음")
        heads = [t for t in p.get("token_slots") or [] if t.get("type") == "header"]
        if len(heads) > MAX_HEADER_SLOTS:
            add("error", "slot_too_many", "토큰 머리글 자리는 %d개까지 (지금 %d개)" % (MAX_HEADER_SLOTS, len(heads)))
        for t in heads:
            if t.get("name", "").lower() in RESERVED_HEADERS:
                add("error", "slot_reserved", "토큰 자리 머리글 %s 는 문지기가 쓰는 머리글이라 안 됨 (쿠키는 type=cookie)" % t.get("name"))
    if sv is not None:
        ver = (sv.get("source") or {}).get("nginx_version")
        if not ver:
            add("warn", "nginx_version_unknown", "서비스 nginx 버전을 모름. 분기 설정(upstream ... resolve)은 nginx 1.27.3 이상이 필요")
        elif tuple(int(x) for x in ver.split(".")[:3]) < NGINX_MIN:
            add("error", "nginx_old", "서비스 nginx %s 는 분기 설정(upstream ... resolve)을 못 씀. 1.27.3 이상 필요" % ver)
        for m in (sv.get("source") or {}).get("nginx_hooks_missing") or []:
            add("error", "nginx_hook_missing", "서비스 nginx에 분기를 받을 자리가 없음: %s (docs/SHADOW.md 5-11)" % m)
    # 보내는 기준
    r = route_of(p)
    if r.get("mode") not in ROUTE_MODES:
        add("error", "route_mode", "route.mode 는 %s 중 하나 (지금 %s)" % (", ".join(ROUTE_MODES), r.get("mode")))
    elif r["mode"] == "source":
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}", str(r.get("source_var"))):
            add("error", "route_source_var", "route.source_var 는 nginx 변수 이름(앞의 $ 없이)이어야 함 (지금 %s)" % r.get("source_var"))
        try:
            idle, mx = int(r["idle_s"]), int(r["max_s"])
            if not (60 <= idle <= 86400 and idle <= mx <= 7 * 86400):
                add("error", "route_time", "route 시간은 60초 ≤ idle_s ≤ 1일, idle_s ≤ max_s ≤ 7일 (지금 %s, %s)" % (idle, mx))
        except (TypeError, ValueError):
            add("error", "route_time", "route.idle_s, max_s 는 초 단위 정수")
        add("warn", "route_source", "출처 단위: 서비스 nginx가 본 $%s 로 출처를 가름. 앞에 프록시·CDN이 있는데 실제 IP 설정"
            "(real_ip_header)이 없으면 모든 사용자가 한 출처로 보여, 열쇠를 쓴 사람 하나 때문에 전부 복제 서버로 감"
            % r.get("source_var"))
    add("info", "builtin_secret", "앱 안에 고정된 비밀값(예: 토큰 서명 키)은 조사로 알 수 없음. 적용 후 확인에서 복제 서버 토큰이 진짜에서 통하는지 시험")
    return out


def check(args):
    p = load(args.plan)
    sv = load(args.survey) if args.survey else None
    res = check_plan(p, sv)
    errors = [r for r in res if r["level"] == "error"]
    doc = {"kind": "xetra-replica-check", "version": VERSION, "made_at": now(),
           "plan": os.path.basename(args.plan), "ok": not errors, "results": res}
    if args.out:
        save(doc, args.out)
    mark = {"error": "멈춤", "warn": "확인", "info": "참고"}
    print("[점검] %s: %s (멈춤 %d, 확인 %d)" % (
        p.get("target"), "통과" if not errors else "멈춤",
        len(errors), len([r for r in res if r["level"] == "warn"])))
    for r in res:
        print("  [%s] %s" % (mark[r["level"]], r["message"]))
    return 0 if not errors else 1


# ───────────────────────── 적용·확인·지우기 (3단계) ─────────────────────────
# 적용은 돌고 있는 서비스에만 (진짜 컨테이너에서 환경 변수 값·저장소 위치를 읽어야 함)
# 서버에서 바꾸는 것: 복제 서버·문지기 컨테이너와 내부 전용망 2개(별도 compose 프로젝트),
#   서비스 nginx를 문지기망에 붙임(docker network connect), 서비스 nginx의 XETRA 폴더에 b/ 설정 3개 + 다시 읽기
# 진짜 서비스의 compose 파일·컨테이너는 고치지 않음

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATES = os.path.join(HERE, "templates")
FRONT_JS = os.path.join(HERE, "front", "front.js")
STATE_ROOT = os.path.join(HERE, "state")
FRONT_IMAGE = "nginx:1.27-alpine"      # 문지기와 격리 시험에 씀 (njs 포함). 서버에 있어야 함
XETRA_NGINX_DIR = "/etc/nginx/xetra"    # 서비스 nginx 안 XETRA 설정 폴더 (docs/DEPLOY.md 1절)
XETRA_LOG_DIR = "/var/log/xetra"
BAIT_PREFIX = "m4xw_"                  # 가짜 열쇠 앞 글자 기본값 (config/bait.default.json). 미끼 설정 도구로 적용했으면 XETRA nginx 폴더의 bait.json 값을 씀
LOGIN_ENV = ("XETRA_B_LOGIN_USER", "XETRA_B_LOGIN_PASSWORD")


def bait_prefix(xdir):
    """XETRA nginx 폴더에 미끼 계획서(tools/bait/bait.py apply가 남김)가 있으면 그 열쇠 앞 글자"""
    try:
        return load(os.path.join(xdir or "", "bait.json"))["names"]["token_prefix"]
    except (OSError, ValueError, KeyError, TypeError):
        return BAIT_PREFIX


def tmpl(name, **vals):
    with open(os.path.join(TEMPLATES, name), encoding="utf-8") as f:
        text = f.read()
    for k, v in vals.items():
        text = text.replace("{{%s}}" % k, v)
    return text


def project_name(p):
    return "xb-" + re.sub(r"[^a-z0-9-]", "-", p["target"].lower())


def state_dir(p):
    return os.path.join(STATE_ROOT, p["target"])


def read_env_file(path):
    out = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def save_private(obj, path):
    """주인만 읽게(600) JSON 저장. compose·계획서에는 비밀값이 없어도 진짜 설정 값이 들어 있으므로"""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")


def write_secret_file(path, values):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("# shadow/installer.py apply 가 만든 값. 커밋하지 않음 (복제 서버 비밀값과 문지기 로그인 계정)\n")
        for k, v in values.items():
            f.write("%s=%s\n" % (k, v))


SRC_HTTP_SOURCE = """js_import xetra_src from /etc/nginx/xetra/b/b_src.js;
js_shared_dict_zone zone=xetra_src:1m timeout=%(max_s)ds evict;
js_set $xetra_src_marked xetra_src.marked;

# 표시된 출처 보기·지우기: 서비스 nginx 컨테이너 안에서만 (바깥 포트로 열지 않음)
#   wget -qO- http://127.0.0.1:18081/status    wget -qO- 'http://127.0.0.1:18081/clear?source=<값>'
server {
    listen 127.0.0.1:18081;
    access_log off;
    location = /status { js_content xetra_src.status; }
    location = /clear  { js_content xetra_src.clear; }
}"""
SRC_HTTP_REQUEST = """# 요청 단위: 출처를 기억하지 않음
map $uri $xetra_src_marked {
    default 0;
}"""
SRC_SERVER_SOURCE = """# 모든 요청(미끼 주소 포함)에서 먼저 계산: 열쇠를 머리글·쿠키에 넣어 왔으면 출처를 표시하고, 표시된 출처면 1
set $xetra_src_on $xetra_src_marked;"""
SRC_SERVER_REQUEST = "# 요청 단위: 출처를 기억하지 않음"
B_FILES = ("b_http.conf", "b_server.conf", "b_location.conf", "b_src.js", "route.json")


def render_b_files(p):
    """서비스 nginx의 XETRA 폴더 b/ 에 넣을 파일 {이름: 내용}"""
    r = route_of(p)
    src = r["mode"] == "source"
    files = {
        "b_http.conf": tmpl("b_http.conf", FRONT=p["front"]["name"],
                            SRC_HTTP=SRC_HTTP_SOURCE % r if src else SRC_HTTP_REQUEST),
        "b_server.conf": tmpl("b_server.conf", SRC_SERVER=SRC_SERVER_SOURCE if src else SRC_SERVER_REQUEST),
        "b_location.conf": tmpl("b_location.conf"),
    }
    if src:
        files["b_src.js"] = tmpl("b_src.js")
        files["route.json"] = json.dumps({k: r[k] for k in ("source_var", "idle_s", "max_s")}, indent=2) + "\n"
    return files


def render_front_conf(p):
    heads = [t for t in p.get("token_slots") or [] if t.get("type") == "header"][:MAX_HEADER_SLOTS]
    sets = "".join("    js_set $xetra_b_h%d main.header%d;\n" % (i, i) for i in range(len(heads)))
    hdrs = "".join("            proxy_set_header %s $xetra_b_h%d;\n" % (t["name"], i) for i, t in enumerate(heads))
    return tmpl("front.nginx.conf", SLOT_SETS=sets, SLOT_HEADERS=hdrs,
                FRONT_SUBNET=p["networks"]["front"]["subnet"])


def compose_healthcheck(h):
    """docker inspect 모양(나노초) → compose 모양"""
    if not h or not h.get("Test"):
        return None
    out = {"test": h["Test"]}
    for k, ck in (("Interval", "interval"), ("Timeout", "timeout"), ("StartPeriod", "start_period")):
        if h.get(k):
            out[ck] = "%ds" % max(1, int(h[k] / 1e9))
    if h.get("Retries"):
        out["retries"] = h["Retries"]
    return out


def render_compose(p, real_env, sdir):
    """복제 서버·문지기 compose (JSON도 YAML이라 compose가 읽음). 비밀값은 ${XB_Sn}으로 .env에서."""
    nb, nf = p["networks"]["replica"], p["networks"]["front"]
    services, volumes = {}, {}
    for s in p["services"]:
        env = {}
        for k in s["env"]["copy"]:
            if k in real_env.get(s["source"], {}):
                env[k] = real_env[s["source"]][k].replace("$", "$$")
        for k, gid in s["env"]["regenerate"].items():
            env[k] = "${XB_%s}" % gid.upper()
        for k, gids in (s["env"].get("regenerate_in_value") or {}).items():
            v = real_env.get(s["source"], {}).get(k)
            if v is None:
                continue
            spans = embedded_secrets(v)
            if len(spans) != len(gids):
                raise SystemExit("%s: %s 값 안 비밀번호 자리가 계획과 다름 (계획을 다시 만들어야 함)" % (s["source"], k))
            out, pos = "", 0
            for (a, b, _), gid in zip(spans, gids):
                out += v[pos:a].replace("$", "$$") + "${XB_%s}" % gid.upper()
                pos = b
            env[k] = out + v[pos:].replace("$", "$$")
        vols = []
        for i, m in enumerate(s["mounts"]):
            if m["action"] == "share_ro":
                vols.append({"type": "bind", "source": m["source"], "target": m["target"], "read_only": True})
            elif m["action"] == "empty":
                vname = "%s-data-%d" % (s["name"], i)
                volumes[vname] = {}
                vols.append({"type": "volume", "source": vname, "target": m["target"]})
            elif m["action"] == "tmpfs":
                vols.append({"type": "tmpfs", "target": m["target"]})
        svc = {"image": s.get("image_id") or s["image"], "restart": "unless-stopped",
               "networks": {nb["name"]: {"aliases": s["aliases"]}}, "environment": env}
        for k in ("command", "entrypoint", "user"):
            if s.get(k):
                svc[k] = s[k]
        hc = compose_healthcheck(s.get("healthcheck"))
        if hc:
            svc["healthcheck"] = hc
        if vols:
            svc["volumes"] = vols
        if s.get("depends_on"):
            svc["depends_on"] = s["depends_on"]
        services[s["name"]] = svc
    front = p["front"]["name"]
    services[front] = {
        "image": FRONT_IMAGE, "restart": "unless-stopped",
        "depends_on": [p["replica"]["name"]],
        "networks": {nb["name"]: {}, nf["name"]: {}},
        "environment": {k: "${%s:-}" % k for k in LOGIN_ENV},
        "volumes": [
            {"type": "bind", "source": os.path.join(sdir, "front.nginx.conf"), "target": "/etc/nginx/nginx.conf", "read_only": True},
            {"type": "bind", "source": FRONT_JS, "target": "/etc/nginx/front.js", "read_only": True},
            {"type": "bind", "source": os.path.join(sdir, "plan.json"), "target": "/etc/nginx/b_plan.json", "read_only": True},
        ],
    }
    return {
        "name": project_name(p),
        "services": services,
        "networks": {nb["name"]: {"internal": True, "ipam": {"config": [{"subnet": nb["subnet"]}]}},
                     nf["name"]: {"internal": True, "ipam": {"config": [{"subnet": nf["subnet"]}]}}},
        "volumes": volumes,
    }


def inspect(name):
    return json.loads(run(["docker", "inspect", name]))[0]


def mount_source(c, dest):
    for m in c.get("Mounts") or []:
        if m.get("Destination") == dest:
            return m.get("Source")
    return None


def compose(p, *a):
    sdir = state_dir(p)
    return run(["docker", "compose", "-p", project_name(p), "-f", os.path.join(sdir, "compose.json"),
                "--env-file", os.path.join(sdir, ".env")] + list(a))


def nginx_reload(nginx):
    r = subprocess.run(["docker", "exec", nginx, "nginx", "-t"], capture_output=True, text=True)
    if r.returncode != 0:
        return False, r.stderr.strip()[-400:]
    run(["docker", "exec", nginx, "nginx", "-s", "reload"])
    return True, ""


def nginx_hooks_missing(text):
    """서비스 nginx 설정(nginx -T)에 복제 서버 분기를 받을 자리가 있는지. 없는 것의 목록 (비어 있으면 다 있음)
    로컬 시연 nginx는 nginx/xetra/*.conf 에 이 자리가 있음. 설정을 직접 쓴 서비스는 손으로 넣어야 함 (docs/SHADOW.md 5-11)"""
    t = strip_comments(text or "")
    miss = []
    for kind, where in (("http", "http 블록"), ("server", "server 블록"), ("location", "요청을 넘기는 location")):
        inc = "include %s/b/*_%s.conf;" % (XETRA_NGINX_DIR, kind)
        if not re.search(r"\binclude\s+%s\s*;" % re.escape(inc[len("include "):-1]), t):
            miss.append("%s에 %s" % (where, inc))
    # 변수 이름 바로 뒤에 { 가 오면 그 변수를 만드는 map
    if not re.search(r"\$xetra_used_bait_token\s*\{", t):
        miss.append("디코이 토큰을 든 요청이면 1인 변수 $xetra_used_bait_token (map)")
    if not re.search(r"\$xetra_shadow\s*\{", t):
        miss.append("복제 서버로 보낸 요청이면 1인 변수: map $proxy_host $xetra_shadow { xetra_b 1; default 0; }")
    if not re.search(r'"shadow"\s*:\s*"?\$xetra_shadow\b', t):
        miss.append('로그 칸 "shadow":$xetra_shadow')
    return miss


def step(msg):
    print("  - " + msg, file=sys.stderr)


def apply(args):
    p = load(args.plan)
    sv = load(args.survey)
    if sv["source"].get("mode") != "running":
        raise SystemExit("적용은 돌고 있는 서비스를 조사한 조사서로만 할 수 있음 (survey --nginx)")
    errs = [r for r in check_plan(p, sv) if r["level"] == "error"]
    if errs:
        raise SystemExit("점검에서 멈춤이 있어 적용하지 않음:\n" + "\n".join("  " + e["message"] for e in errs))
    nginx = sv["source"]["nginx_container"]
    print("[적용] %s → 복제 서버 %d개 + 문지기" % (p["target"], len(p["services"])), file=sys.stderr)

    # 준비 확인 (아무것도 바꾸기 전)
    nc = inspect(nginx)
    xdir = mount_source(nc, XETRA_NGINX_DIR)
    if not xdir:
        raise SystemExit("서비스 nginx에 XETRA 설정 폴더(%s)가 붙어 있지 않음 (docs/DEPLOY.md 1절)" % XETRA_NGINX_DIR)
    full = run(["docker", "exec", nginx, "nginx", "-T"])
    miss = nginx_hooks_missing(full)            # 조사한 뒤에 설정이 바뀌었을 수 있어 지금 설정으로 다시 봄
    if miss:
        raise SystemExit("서비스 nginx에 분기를 받을 자리가 없음 (docs/SHADOW.md 5-11):\n" + "\n".join("  " + m for m in miss))
    if route_of(p)["mode"] == "source":
        if not re.search(r"(?m)^\s*load_module\s+\S*ngx_http_js_module\.so\s*;", full):
            raise SystemExit("출처 단위로 보내려면 서비스 nginx 설정 맨 위(main)에 njs 모듈이 켜져 있어야 함:\n"
                             "  load_module modules/ngx_http_js_module.so;\n"
                             "(nginx 공식 이미지에는 모듈 파일이 들어 있음. 요청 단위로 하려면 plan --route request)")
        if route_of(p)["source_var"] == "remote_addr" and "real_ip_header" not in full:
            print("  ! 서비스 nginx에 실제 IP 설정(real_ip_header)이 없음. 앞에 프록시·CDN이 있으면 모든 사용자가 한 출처로 보임",
                  file=sys.stderr)
    for img in [FRONT_IMAGE] + [s.get("image_id") or s["image"] for s in p["services"]]:
        if subprocess.run(["docker", "image", "inspect", img], capture_output=True).returncode != 0:
            raise SystemExit("이미지가 서버에 없음: %s (인터넷이 막힌 서버면 설치 파일에 같이 넣어야 함)" % img)
    env_src = dict(read_env_file(args.env_file))
    env_src.update({k: os.environ[k] for k in LOGIN_ENV if os.environ.get(k)})
    if p.get("login") and not all(env_src.get(k) for k in LOGIN_ENV):
        print("  ! 로그인 계정(%s)이 없어 문지기는 토큰을 바꿔 끼우지 않고 그대로 넘김" % ", ".join(LOGIN_ENV), file=sys.stderr)
    real_env = {}
    for s in p["services"]:
        c = sv["services"][s["source"]]["container"]
        real_env[s["source"]] = dict(e.split("=", 1) if "=" in e else (e, "")
                                     for e in (inspect(c)["Config"].get("Env") or []))
        # 그대로 복사할 값에 비밀번호 자리가 있으면 멈춤 (조사 뒤에 값이 바뀐 경우 등). 진짜 비밀번호를 복제 서버에 넣지 않게
        leak = [k for k in s["env"]["copy"] if embedded_secrets(real_env[s["source"]].get(k, ""))]
        if leak:
            raise SystemExit("%s: 그대로 복사할 환경 변수 %s 값 안에 비밀번호가 있음. 조사·계획을 다시 해야 함"
                             % (s["source"], ", ".join(leak)))

    # 1) 상태 폴더: 계획서, 문지기 설정, compose, 비밀값(.env, 다시 적용해도 같은 값 유지)
    sdir = state_dir(p)
    os.makedirs(sdir, exist_ok=True)
    old = read_env_file(os.path.join(sdir, ".env"))
    secrets = {}
    for s in p["services"]:
        gids = list(s["env"]["regenerate"].values())
        for v in (s["env"].get("regenerate_in_value") or {}).values():
            gids += v
        for gid in gids:
            k = "XB_%s" % gid.upper()
            secrets[k] = old.get(k) or os.urandom(18).hex()
    for k in LOGIN_ENV:
        if env_src.get(k):
            secrets[k] = env_src[k]
    write_secret_file(os.path.join(sdir, ".env"), secrets)
    save(p, os.path.join(sdir, "plan.json"))
    with open(os.path.join(sdir, "front.nginx.conf"), "w", encoding="utf-8") as f:
        f.write(render_front_conf(p))
    save_private(render_compose(p, real_env, sdir), os.path.join(sdir, "compose.json"))
    step("상태 폴더 %s (.env·compose.json 은 권한 600)" % os.path.relpath(sdir))

    # 적용 기록을 먼저 남김: 아래 어디서 실패해도 remove로 지울 수 있게
    fnet = "%s_%s" % (project_name(p), p["networks"]["front"]["name"])
    bdir = os.path.join(xdir, "b")
    save({"applied_at": now(), "nginx": nginx, "front_network": fnet, "nginx_b_dir": bdir,
          "plan": os.path.abspath(args.plan), "allow_shared_signing_key": bool(args.allow_shared_signing_key)},
         os.path.join(sdir, "applied.json"))
    try:
        # 2) 복제 서버·문지기 띄우기
        compose(p, "up", "-d", "--remove-orphans")
        step("복제 서버·문지기 시작 (compose 프로젝트 %s)" % project_name(p))

        # 3) 서비스 nginx를 문지기망에 붙이기
        if fnet not in (nc["NetworkSettings"].get("Networks") or {}):
            run(["docker", "network", "connect", fnet, nginx])
        step("서비스 nginx를 %s 에 붙임" % fnet)

        # 4) 서비스 nginx에 분기 설정 넣고 검사 → 다시 읽기
        os.makedirs(bdir, exist_ok=True)
        files = render_b_files(p)
        for n in B_FILES:                      # 예전 적용이 남긴 출처 표시 파일 등 이번에 안 쓰는 것은 지움
            if n not in files and os.path.exists(os.path.join(bdir, n)):
                os.remove(os.path.join(bdir, n))
        for n, text in files.items():
            with open(os.path.join(bdir, n), "w", encoding="utf-8") as f:
                f.write(text)
        ok, err = nginx_reload(nginx)
        if not ok:
            raise RuntimeError("서비스 nginx 설정 검사 실패:\n" + err)
        step("서비스 nginx에 분기 설정(%s/b/) 넣고 다시 읽음. 보내는 기준: %s" % (XETRA_NGINX_DIR, route_text(p)))
    except (RuntimeError, SystemExit, OSError) as e:
        print("[적용] 실패해서 자동으로 지움: %s" % e, file=sys.stderr)
        remove(argparse.Namespace(target=p["target"]))
        return 1
    print("[적용] 끝. 이어서 자동 확인 (실패하면 자동으로 지움)", file=sys.stderr)
    return verify(argparse.Namespace(target=p["target"], url=args.url, keep=args.keep,
                                     allow_shared_signing_key=args.allow_shared_signing_key))


def remove(args):
    sdir = os.path.join(STATE_ROOT, args.target)
    if not os.path.exists(os.path.join(sdir, "applied.json")):
        raise SystemExit("적용 기록이 없음: %s" % sdir)
    a = load(os.path.join(sdir, "applied.json"))
    p = load(os.path.join(sdir, "plan.json"))
    print("[지우기] %s" % p["target"], file=sys.stderr)
    for n in B_FILES:
        f = os.path.join(a["nginx_b_dir"], n)
        if os.path.exists(f):
            os.remove(f)
    ok, err = nginx_reload(a["nginx"])
    step("서비스 nginx 분기 설정 뺌, 다시 읽음" + ("" if ok else " (검사 실패: %s)" % err))
    subprocess.run(["docker", "network", "disconnect", a["front_network"], a["nginx"]], capture_output=True)
    step("서비스 nginx를 문지기망에서 뗌")
    compose(p, "down", "-v", "--remove-orphans")
    step("복제 서버·문지기·복제 저장소 지움")
    for n in (".env", "plan.json", "front.nginx.conf", "compose.json", "applied.json", "verify.json"):
        if os.path.exists(os.path.join(sdir, n)):
            os.remove(os.path.join(sdir, n))
    os.rmdir(sdir)
    print("[지우기] 끝", file=sys.stderr)
    return 0


# ── 확인 (⑤) ──

def http(url, headers=None, method="GET", data=None):
    import urllib.request
    import urllib.error
    req = urllib.request.Request(url, headers=headers or {}, method=method, data=data)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception:
        return None, b""


def strip_html_comments(b):
    return re.sub(rb"<!--.*?-->", b"", b, flags=re.S)


def log_lines(path, run_id):
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f.readlines()[-3000:]:
                if run_id in line:
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        pass
    except OSError:
        pass
    return out


def published_url(nc):
    """서비스 nginx가 바깥에 연 주소. 80을 먼저, 없으면 연 포트가 하나뿐일 때 그것"""
    opened = [(port, binds) for port, binds in (nc["NetworkSettings"].get("Ports") or {}).items()
              if port.endswith("/tcp") and binds]
    pick = [x for x in opened if x[0] == "80/tcp"] or (opened if len(opened) == 1 else [])
    if not pick:
        return None
    b = pick[0][1][0]
    host = b.get("HostIp") if b.get("HostIp") not in (None, "", "0.0.0.0", "::") else "127.0.0.1"
    return "http://%s:%s" % (host, b["HostPort"])


def src_call(nginx, path):
    """서비스 nginx 안의 출처 표시 상태·지우기 주소 부르기 (wget이나 curl). 실패면 None"""
    url = SRC_STATUS + path
    r = subprocess.run(["docker", "exec", nginx, "sh", "-c",
                        "wget -qO- '%s' 2>/dev/null || curl -fsS '%s'" % (url, url)], capture_output=True, text=True)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return None


def src_keys(nginx):
    st = src_call(nginx, "/status")
    return None if st is None else {x["source"] for x in st.get("sources") or [] if x.get("active")}


def src_clear(nginx, keys):
    import urllib.parse
    for k in keys:
        src_call(nginx, "/clear?source=" + urllib.parse.quote(k, safe=""))


def token_headers(p, token):
    h = {}
    for t in p.get("token_slots") or []:
        if t["type"] == "header":
            h[t["name"]] = (t.get("format") or "{token}").replace("{token}", token)
        elif t["type"] == "cookie":
            h["Cookie"] = ((h.get("Cookie") + "; ") if h.get("Cookie") else "") + "%s=%s" % (t["name"], token)
    return h


def verify(args):
    sdir = os.path.join(STATE_ROOT, args.target)
    a = load(os.path.join(sdir, "applied.json"))
    p = load(os.path.join(sdir, "plan.json"))
    proj = project_name(p)
    front_c = "%s-%s-1" % (proj, p["front"]["name"])
    allow_key = bool(getattr(args, "allow_shared_signing_key", False) or a.get("allow_shared_signing_key"))
    nc = inspect(a["nginx"])
    url = args.url or published_url(nc)
    logf = os.path.join(mount_source(nc, XETRA_LOG_DIR) or "", "access.jsonl")
    res = []
    def add(ok, code, msg, level="error"):    # error: 실패면 끝 코드 1, warn: 알려 주기만 (앱 성질이라 설치기가 못 고침)
        res.append({"ok": ok, "level": level, "code": code, "message": msg})
    print("[확인] %s (%s)" % (p["target"], url), file=sys.stderr)
    if not url:
        raise SystemExit("서비스 주소를 모름: --url 로 지정")

    # V1 문지기 상태
    want = "ok" if p.get("login") else "no_login"
    st = {}
    for _ in range(12):
        r = subprocess.run(["docker", "exec", front_c, "wget", "-qO-", "http://127.0.0.1:8081/status"],
                           capture_output=True, text=True)
        try:
            st = json.loads(r.stdout)
        except ValueError:
            st = {}
        if st.get("state") == want:
            break
        time.sleep(5)
    add(st.get("state") == want, "front_state", "문지기 상태 %s (기대 %s)" % (st.get("state"), want))

    # V2~V4 요청 보내고 XETRA 로그로 확인. 단계마다 run_id 끝을 달리해 로그 줄을 가름
    route = route_of(p)
    by_src = route["mode"] == "source"
    run_id = "xb-verify-%s" % os.urandom(4).hex()
    # 열쇠 모양: 앞 글자 + 16진수 8자리 이상 (xetra_http.conf의 $xetra_used_bait_token). 발급 기록에 없는 값이라 R-094(검증)는 안 걸림
    key = {"X-Api-Key": bait_prefix(mount_source(nc, XETRA_NGINX_DIR)) + os.urandom(16).hex()}

    def rid(step_name, h=None):
        return dict(h or {}, **{"X-Run-Id": "%s-%s" % (run_id, step_name)})

    def logged(step_name):
        time.sleep(1)
        return [(l.get("path"), l.get("used_bait_token"), l.get("shadow"))
                for l in log_lines(logf, run_id) if l.get("run_id") == "%s-%s" % (run_id, step_name)]

    before = src_keys(a["nginx"]) if by_src else set()
    if by_src and before is None:
        add(False, "src_status", "서비스 nginx 안 출처 표시 상태(%s/status)를 읽지 못함" % SRC_STATUS)
        before = set()
    s0, b0 = http(url + "/", rid("plain"))
    for _ in range(18):                        # 복제 서버가 막 떠서 아직 준비 중일 수 있음 (최대 90초)
        s1, b1 = http(url + "/", rid("key", key))
        if s1 == s0 or s1 not in (None, 502, 503, 504):
            break
        time.sleep(5)
    time.sleep(1)
    add(("/", 0, 0) in logged("plain"), "real_path", "열쇠 없는 요청은 진짜로 (shadow=0), 응답 %s" % s0)
    add(("/", 1, 1) in logged("key"), "replica_path", "열쇠 든 요청은 복제 쪽으로 (shadow=1), 응답 %s" % s1)
    c0, c1 = strip_html_comments(b0), strip_html_comments(b1)
    same = s0 == s1 and (len(c0) == len(c1) or abs(len(c0) - len(c1)) <= max(64, 0.02 * max(len(c0), 1)))
    add(same, "same_look", "첫 화면이 진짜와 같음 (응답 %s/%s, 주석 뺀 크기 %d/%d)" % (s0, s1, len(c0), len(c1)))
    note = b"<!--" in b1 and (b"<!--" in b0)
    add(note or b"<html" not in b0.lower(), "note", "숨은 메모가 복제 쪽에도 있음" if note else "HTML이 아니라 숨은 메모 해당 없음")

    # V7 출처 단위: 열쇠를 쓴 확인 출처가 표시되고, 그 출처의 열쇠 없는 다음 요청도 복제 쪽으로
    mine = set()
    if by_src:
        mine = (src_keys(a["nginx"]) or set()) - before
        add(len(mine) == 1, "src_marked", "열쇠를 쓴 출처가 표시됨 (새 표시 %d개)" % len(mine))
        http(url + "/", rid("after"))
        add(("/", 0, 1) in logged("after"), "src_route", "표시된 출처의 열쇠 없는 다음 요청도 복제 쪽으로 (shadow=1)")

    if p.get("login") and p.get("check"):
        c = p["check"]
        sk, _ = http(url + c["path"], rid("swap", key), method=c.get("method", "GET"))
        sp, _ = http(url + c["path"], rid("swap-plain"), method=c.get("method", "GET"))
        add(sk == c["expect_status"], "swap", "열쇠로 %s %s → %s (기대 %s, 열쇠 없이는 %s)" % (
            c.get("method", "GET"), c["path"], sk, c["expect_status"], sp))
        if by_src:
            # 표시된 출처라도 열쇠 없는 요청에는 관리자 토큰을 끼우지 않음 (문지기 X-B-Key)
            add(sp != c["expect_status"] and any(x[2] == 1 for x in logged("swap-plain")), "no_swap_without_key",
                "표시된 출처의 열쇠 없는 %s 는 복제 쪽으로 가되 관리자가 아님 (응답 %s)" % (c["path"], sp))
            src_clear(a["nginx"], mine)       # 아래 V5는 진짜 서버로 가야 함
        # V5 복제 서버 토큰이 진짜에서도 통하는가 (앱 안에 고정된 서명 키 등)
        env = read_env_file(os.path.join(sdir, ".env"))
        if all(env.get(k) for k in LOGIN_ENV):
            filled = _fill(p["login"]["body"], env)
            if p["login"].get("content_type", "application/json") == "application/json":
                body = json.dumps(filled).encode()
            else:
                import urllib.parse
                body = urllib.parse.urlencode(filled).encode()
            r = subprocess.run(["docker", "exec", "-i", front_c, "curl", "-s", "-X", p["login"]["method"],
                                "-H", "Content-Type: " + p["login"].get("content_type", "application/json"),
                                "--data-binary", "@-", "http://%s:%s%s" % (p["replica"]["name"], p["replica"]["port"], p["login"]["path"])],
                               input=body, capture_output=True)
            tok = None
            try:
                tok = _pick(json.loads(r.stdout), p["login"]["token_path"])
            except ValueError:
                pass
            if tok:
                sr, _ = http(url + c["path"], rid("leak", token_headers(p, tok)), method=c.get("method", "GET"))
                went = logged("leak")
                if went and not any(x[2] == 0 for x in went):
                    add(False, "replica_token_on_real", "복제 서버 토큰 시험 요청이 진짜로 가지 않아 시험 못 함")
                elif sr != c["expect_status"]:
                    add(True, "replica_token_on_real", "복제 서버 토큰은 진짜에서 안 통함 (응답 %s)" % sr)
                elif allow_key:
                    add(False, "replica_token_on_real",
                        "복제 서버 토큰이 진짜에서도 통함 (응답 %s). --allow-shared-signing-key 로 알고 켬. "
                        "공격자가 복제 서버에서 얻은 토큰으로 진짜에 들어갈 수 있음" % sr, level="warn")
                else:
                    add(False, "replica_token_on_real",
                        "복제 서버 토큰이 진짜에서도 통함 (응답 %s). 앱 안에 고정된 서명 키 때문. 복제 서버의 서명 키를 진짜와 "
                        "다르게 할 수 없으면 켜지 않음 (알고 켜려면 --allow-shared-signing-key)" % sr)
            else:
                add(False, "replica_token_on_real", "복제 서버 토큰을 받지 못해 시험 못 함")

    # V7 끝: 확인 출처의 표시를 지우면 다시 진짜로. 확인 요청이 남긴 표시는 남기지 않음
    if by_src:
        src_clear(a["nginx"], mine | ((src_keys(a["nginx"]) or set()) - before))
        http(url + "/", rid("cleared"))
        add(("/", 0, 0) in logged("cleared"), "src_cleared", "표시를 지운 출처는 다시 진짜로 (shadow=0)")

    # V6 격리: 복제망에서 바깥·진짜·서비스 nginx·문지기로 못 감, 복제 서버로만 감
    nb = "%s_%s" % (proj, p["networks"]["replica"]["name"])
    probes = [("인터넷 1.1.1.1:80", "1.1.1.1", 80)]
    reals = [a["nginx"]] + [s["container"] for s in p["services"] if s.get("container")]
    for cname in reals:
        ci = inspect(cname)
        ports = [int(k.split("/")[0]) for k in (ci["Config"].get("ExposedPorts") or {})] or [80]
        for net, nv in (ci["NetworkSettings"].get("Networks") or {}).items():
            if nv.get("IPAddress"):
                for port in ports:
                    probes.append(("%s %s:%d" % (cname, nv["IPAddress"], port), nv["IPAddress"], port))
    fi = inspect(front_c)
    for net, nv in (fi["NetworkSettings"].get("Networks") or {}).items():
        probes.append(("문지기 %s HTTP" % nv["IPAddress"], nv["IPAddress"], -80))
    script = []
    for label, ip, port in probes:
        if port < 0:
            script.append("if wget -q -T 4 -O- http://%s:%d/ >/dev/null 2>&1; then echo 'OPEN|%s'; else echo 'BLOCK|%s'; fi" % (ip, -port, label, label))
        else:
            script.append("if nc -z -w 4 %s %d >/dev/null 2>&1; then echo 'OPEN|%s'; else echo 'BLOCK|%s'; fi" % (ip, port, label, label))
    script.append("if nc -z -w 4 %s %d; then echo 'REPLICA|ok'; else echo 'REPLICA|no'; fi" % (p["replica"]["name"], p["replica"]["port"]))
    r = subprocess.run(["docker", "run", "--rm", "--network", nb, "--entrypoint", "sh", FRONT_IMAGE, "-c", "\n".join(script)],
                       capture_output=True, text=True)
    opened = [l.split("|", 1)[1] for l in r.stdout.splitlines() if l.startswith("OPEN|")]
    blocked = [l for l in r.stdout.splitlines() if l.startswith("BLOCK|")]
    add(not opened and len(blocked) == len(probes), "isolation",
        "복제망에서 %d곳 모두 막힘" % len(probes) if not opened else "복제망에서 열림: %s" % ", ".join(opened))
    add("REPLICA|ok" in r.stdout, "replica_reachable", "복제망 안에서 복제 서버에는 닿음")

    ok = all(x["ok"] for x in res if x["level"] == "error")
    warns = sum(1 for x in res if not x["ok"] and x["level"] == "warn")
    save({"kind": "xetra-replica-verify", "made_at": now(), "target": p["target"], "ok": ok,
          "warnings": warns, "allow_shared_signing_key": allow_key, "run_id": run_id, "results": res}, os.path.join(sdir, "verify.json"))
    print("[확인] %s: %s%s" % (p["target"], "통과" if ok else "실패", " (경고 %d)" % warns if warns else ""))
    for x in res:
        print("  [%s] %s" % ("통과" if x["ok"] else ("실패" if x["level"] == "error" else "경고"), x["message"]))
    print("  (확인 요청은 XETRA 로그에 run_id=%s-<단계> 로 남음)" % run_id)
    failed = os.path.join(STATE_ROOT, "%s.failed-verify.json" % p["target"])
    if ok and os.path.exists(failed):
        os.remove(failed)                      # 전에 실패했던 결과는 지움
    if not ok and not getattr(args, "keep", False):
        # 확인 실패: 진짜 서비스에 영향이 남지 않게 자동으로 지움. 결과는 상태 폴더 밖에 남김
        shutil.copyfile(os.path.join(sdir, "verify.json"), failed)
        print("[확인] 실패라서 자동으로 지움 (결과: %s, 지우지 않으려면 --keep)" % os.path.relpath(failed))
        sys.stdout.flush()
        remove(argparse.Namespace(target=p["target"]))
    return 0 if ok else 1


def _fill(v, env):
    vals = {"user": env.get(LOGIN_ENV[0], ""), "password": env.get(LOGIN_ENV[1], "")}
    if isinstance(v, str):
        for k, x in vals.items():
            v = v.replace("{%s}" % k, x)
        return v
    if isinstance(v, dict):
        return {k: _fill(x, env) for k, x in v.items()}
    if isinstance(v, list):
        return [_fill(x, env) for x in v]
    return v


def _pick(obj, path):
    for k in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(k)
    return obj if isinstance(obj, str) else None



def main(argv=None):
    ap = argparse.ArgumentParser(description="XETRA 복제 서버 설치기 (조사·계획·점검·적용·확인·지우기)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("survey", help="조사서 만들기 (읽기만)")
    a.add_argument("--nginx", help="돌고 있는 서비스 nginx 컨테이너 이름")
    a.add_argument("--compose", action="append", help="compose 파일 (여러 번 줄 수 있음)")
    a.add_argument("--nginx-service", default="nginx", help="compose 안의 서비스 nginx 이름 (기본 nginx)")
    a.add_argument("--nginx-conf", action="append", help="compose 방식에서 읽을 nginx 설정 파일")
    a.add_argument("--target", help="복제할 대상 host[:port] (nginx 설정으로 못 고를 때)")
    a.add_argument("--out", default="-")
    a = sub.add_parser("plan", help="복제 계획서 만들기")
    a.add_argument("--survey", required=True)
    a.add_argument("--login", help="로그인 방법 파일 (login, check, token_slots). 없으면 그대로 넘김")
    a.add_argument("--subnets", help="복제망,문지기망 주소 대역을 직접 지정 (예: 10.250.77.0/24,10.250.78.0/24)")
    a.add_argument("--route", choices=ROUTE_MODES, default=ROUTE_DEFAULT["mode"],
                   help="복제 서버로 보내는 기준: source(열쇠를 쓴 출처의 다음 요청까지, 기본) / request(열쇠 든 요청만)")
    a.add_argument("--source-var", default=ROUTE_DEFAULT["source_var"],
                   help="출처를 가를 nginx 변수 (앞의 $ 없이, 기본 remote_addr)")
    a.add_argument("--idle-s", type=int, default=ROUTE_DEFAULT["idle_s"], help="요청이 이 초 동안 없으면 표시를 지움 (기본 900)")
    a.add_argument("--max-s", type=int, default=ROUTE_DEFAULT["max_s"], help="마지막 열쇠 사용 뒤 이 초가 지나면 표시를 지움 (기본 10800)")
    a.add_argument("--out", default="-")
    a = sub.add_parser("check", help="복제 계획서 점검")
    a.add_argument("--plan", required=True)
    a.add_argument("--survey", help="조사서 (있으면 진짜 서비스의 위험한 설정·주소 겹침까지 봄)")
    a.add_argument("--out")
    a = sub.add_parser("apply", help="복제 서버·문지기를 띄우고 서비스 nginx에 분기를 넣음 (돌고 있는 서비스만)")
    a.add_argument("--plan", required=True)
    a.add_argument("--survey", required=True, help="survey --nginx 로 만든 조사서")
    a.add_argument("--env-file", default=".env", help="문지기 로그인 계정(XETRA_B_LOGIN_USER/PASSWORD)을 읽을 파일 (기본 .env)")
    a.add_argument("--url", help="확인에 쓸 서비스 주소 (기본: 서비스 nginx가 연 포트)")
    a.add_argument("--keep", action="store_true", help="확인이 실패해도 지우지 않음 (원인 볼 때)")
    a.add_argument("--allow-shared-signing-key", action="store_true",
                   help="복제 서버 토큰이 진짜에서도 통해도 켬 (앱 안에 서명 키가 고정된 서비스를 알고 켤 때만, 확인 결과에 남음)")
    a = sub.add_parser("verify", help="적용한 복제 서버 자동 확인")
    a.add_argument("--target", required=True, help="대상 서비스 이름 (계획서의 target)")
    a.add_argument("--url", help="서비스 주소 (기본: 서비스 nginx가 연 80 포트)")
    a.add_argument("--keep", action="store_true", help="확인이 실패해도 지우지 않음 (원인 볼 때)")
    a.add_argument("--allow-shared-signing-key", action="store_true",
                   help="복제 서버 토큰이 진짜에서도 통해도 켬 (앱 안에 서명 키가 고정된 서비스를 알고 켤 때만, 확인 결과에 남음)")
    a = sub.add_parser("remove", help="복제 서버·문지기·분기 설정을 지워 원래대로")
    a.add_argument("--target", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "survey":
        survey(args)
        return 0
    if args.cmd == "plan":
        plan(args)
        return 0
    if args.cmd == "apply":
        return apply(args)
    if args.cmd == "verify":
        return verify(args)
    if args.cmd == "remove":
        return remove(args)
    return check(args)


if __name__ == "__main__":
    sys.exit(main())
