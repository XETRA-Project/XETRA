"""복제 서버 설치기 단위 시험 (docker 없이). 실행: python3 -m unittest discover -s shadow/tests"""
import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import installer as I  # noqa: E402

NGINX = """
http {
  upstream xetra_b { server b-front:80 resolve; }   # XETRA 것: 빼야 함
  upstream app_pool { server crapi-web:8080; }
  server {
    location / { proxy_pass http://juice-shop:3000; }      # 주석 속 proxy_pass http://evil:1;
    location /api/ { proxy_pass http://app_pool; }
    location = /__xb { proxy_pass http://xetra_b$request_uri; }
  }
}
"""

SECRET = "S3cr3t-value-must-not-leak"


def rec(name, nets, deps=(), env=None, mounts=(), **kw):
    r = {"name": name, "container": name, "project": "p", "image": "img/%s:1" % name, "image_id": None,
         "command": None, "entrypoint": None, "user": None, "env": env or {}, "env_files": [],
         "networks": {n: [name] for n in nets}, "mounts": list(mounts), "published_ports": [],
         "depends_on": list(deps), "network_mode": "", "privileged": False, "cap_add": [],
         "healthcheck": None, "built": False}
    r.update(kw)
    return r


def crapi_like():
    return [
        rec("nginx", ["front", "backend"], deps=["web", "other-target"]),
        rec("web", ["backend", "private"], deps=["identity"]),
        rec("identity", ["private"], deps=["postgres"],
            env={"DB_HOST": "postgres", "DB_PASSWORD": SECRET, "SMTP_PASS": "", "API_GATEWAY_URL": "http://127.0.0.1:9",
                 # 이름은 평범하지만 값 안에 진짜 비밀번호가 든 것 (리뷰 #46)
                 "DATABASE_URL": "postgres://app:%s@postgres:5432/app?sslmode=disable" % SECRET,
                 "REDIS_URL": "redis://:other-pass@cache:6379/0",
                 "CONN": "Server=db;User Id=sa;Password=%s;" % SECRET}),
        rec("postgres", ["private"], env={"POSTGRES_PASSWORD": SECRET},
            mounts=[{"type": "volume", "source": "pgdata", "target": "/var/lib/postgresql/data", "rw": True}]),
        rec("mail", ["private"]),
        rec("other-target", ["backend"]),            # 같은 backend 망의 다른 대상: 복제하면 안 됨
        rec("ids", ["x"], deps=["nginx"]),            # nginx에 기대는 서비스: 빼야 함
    ]


def make_survey(recs, target="web", port=80, in_use=()):
    why = I.related_services(target, recs, "nginx")
    names = [r["name"] for r in recs]
    rel = [r for r in recs if r["name"] in why]
    groups, embedded = I.secret_groups(rel)
    return {"kind": "xetra-replica-survey", "made_at": "t", "source": {"mode": "test"},
            "target": {"service": target, "host": target, "port": port},
            "related": [{"service": n, "why": why[n]} for n in why],
            "services": {r["name"]: I.public_record(r, names) for r in rel},
            "secret_groups": groups, "embedded_secret_groups": embedded,
            "networks_in_use": list(in_use)}


def make_plan(sv, login=None, subnets="10.250.10.0/24,10.250.11.0/24"):
    import tempfile
    d = tempfile.mkdtemp()
    sp, pp = os.path.join(d, "s.json"), os.path.join(d, "p.json")
    I.save(sv, sp)
    args = type("A", (), {"survey": sp, "login": None, "subnets": subnets, "out": pp})()
    if login:
        lp = os.path.join(d, "l.json")
        I.save(login, lp)
        args.login = lp
    I.plan(args)
    return I.load(pp)


class NginxTest(unittest.TestCase):
    def test_proxy_targets(self):
        t = I.proxy_targets(NGINX)
        self.assertEqual([(x["host"], x["port"]) for x in t], [("juice-shop", 3000), ("crapi-web", 8080)])


class SurveyTest(unittest.TestCase):
    def test_related(self):
        why = I.related_services("web", crapi_like(), "nginx")
        self.assertEqual(set(why), {"web", "identity", "postgres", "mail"})
        self.assertIn("depends_on", why["identity"])

    def test_no_secret_values_in_survey(self):
        sv = make_survey(crapi_like())
        text = json.dumps(sv, ensure_ascii=False)
        self.assertNotIn(SECRET, text)
        self.assertNotIn("other-pass", text)                       # 주소 속 비밀번호도 조사서에 안 남음
        self.assertNotIn(SECRET, json.dumps(make_plan(sv), ensure_ascii=False))
        self.assertEqual(sv["services"]["identity"]["env_service_refs"], {"DB_HOST": ["postgres"], "DATABASE_URL": ["postgres"]})
        self.assertIn("API_GATEWAY_URL", sv["services"]["identity"]["env_url_names"])

    def test_secret_groups(self):
        g, e = I.secret_groups(crapi_like())
        self.assertEqual(g["identity"]["DB_PASSWORD"], g["postgres"]["POSTGRES_PASSWORD"])
        self.assertNotIn("SMTP_PASS", g.get("identity", {}))       # 비어 있는 값은 그대로
        # 값 안 비밀번호: DB 비밀번호와 같으면 같은 묶음, 다르면 새 묶음
        s1 = g["postgres"]["POSTGRES_PASSWORD"]
        self.assertEqual([s1], e["identity"]["DATABASE_URL"])
        self.assertEqual([s1], e["identity"]["CONN"])
        self.assertNotEqual([s1], e["identity"]["REDIS_URL"])
        self.assertNotIn("API_GATEWAY_URL", e["identity"])         # 비밀번호 없는 주소는 그대로

    def test_secret_names(self):
        for k in ["DB_PASSWORD", "JWT_SECRET", "API_KEY", "ACCESS_TOKEN", "TLS_KEY_PASSWORD"]:
            self.assertTrue(I.is_secret_name(k), k)
        for k in ["SMTP_AUTH", "TLS_KEYSTORE_TYPE", "TLS_KEY_ALIAS", "PATH", "MONKEY", "SSL_CERT_FILE"]:
            self.assertFalse(I.is_secret_name(k), k)


class PlanCheckTest(unittest.TestCase):
    def test_plan_ok(self):
        p = make_plan(make_survey(crapi_like()))
        self.assertNotIn(SECRET, json.dumps(p, ensure_ascii=False))
        self.assertEqual(p["replica"], {"name": "web-b", "port": 80})
        pg = [s for s in p["services"] if s["source"] == "postgres"][0]
        self.assertEqual(pg["mounts"][0]["action"], "empty")
        self.assertEqual(pg["aliases"], ["postgres"])
        res = I.check_plan(p, make_survey(crapi_like()))
        self.assertFalse([r for r in res if r["level"] == "error"], res)

    def test_banned_name(self):
        p = make_plan(make_survey(crapi_like()))
        p["services"][0]["name"] = "web-shadow"
        codes = [r["code"] for r in I.check_plan(p) if r["level"] == "error"]
        self.assertIn("name_banned", codes)

    def test_subnet_overlap(self):
        sv = make_survey(crapi_like(), in_use=[{"name": "corp", "subnets": ["10.250.0.0/16"], "internal": False}])
        p = make_plan(sv)
        codes = [r["code"] for r in I.check_plan(p, sv) if r["level"] == "error"]
        self.assertIn("subnet_overlap", codes)

    def test_auto_subnet_avoids_in_use(self):
        sv = make_survey(crapi_like(), in_use=[{"name": "a", "subnets": ["10.250.0.0/23"], "internal": False}])
        p = make_plan(sv, subnets=None)
        self.assertEqual(p["networks"]["replica"]["subnet"], "10.250.2.0/24")

    def test_dangerous_real_settings(self):
        recs = crapi_like()
        for r in recs:
            if r["name"] == "identity":
                r["privileged"] = True
                r["mounts"].append({"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock", "rw": False})
        sv = make_survey(recs)
        codes = [r["code"] for r in I.check_plan(make_plan(sv), sv) if r["level"] == "error"]
        self.assertIn("privileged", codes)
        self.assertIn("docker_sock", codes)

    def test_login(self):
        login = {"login": {"method": "POST", "path": "/l", "body": {"u": "{user}"}, "token_path": "t"},
                 "check": {"method": "GET", "path": "/c", "expect_status": 200, "interval_s": 60},
                 "token_slots": [{"type": "header", "name": "X-Auth-Token", "format": "{token}"}]}
        res = I.check_plan(make_plan(make_survey(crapi_like()), login=login))
        self.assertEqual([], [r["code"] for r in res if r["level"] == "error"])    # 아무 헤더 이름이나 됨
        many = copy.deepcopy(login)
        many["token_slots"] = [{"type": "header", "name": "X-H%d" % i} for i in range(5)]
        res = I.check_plan(make_plan(make_survey(crapi_like()), login=many))
        self.assertIn("slot_too_many", [r["code"] for r in res if r["level"] == "error"])
        rsv = copy.deepcopy(login)
        rsv["token_slots"] = [{"type": "header", "name": "Cookie"}]
        res = I.check_plan(make_plan(make_survey(crapi_like()), login=rsv))
        self.assertIn("slot_reserved", [r["code"] for r in res if r["level"] == "error"])
        bad = copy.deepcopy(login)
        del bad["login"]["token_path"]
        res = I.check_plan(make_plan(make_survey(crapi_like()), login=bad))
        self.assertIn("login_incomplete", [r["code"] for r in res if r["level"] == "error"])
        res = I.check_plan(make_plan(make_survey(crapi_like())))
        self.assertIn("no_login", [r["code"] for r in res])

    def test_render(self):
        login = {"login": {"method": "POST", "path": "/l", "body": {"u": "{user}"}, "token_path": "t"},
                 "check": {"method": "GET", "path": "/c", "expect_status": 200, "interval_s": 60},
                 "token_slots": [{"type": "header", "name": "Authorization", "format": "Bearer {token}"},
                                 {"type": "header", "name": "X-Auth-Token"}, {"type": "cookie", "name": "t"}]}
        p = make_plan(make_survey(crapi_like()), login=login)
        conf = I.render_front_conf(p)
        self.assertNotIn("{{", conf)
        self.assertIn("proxy_set_header X-Auth-Token $xetra_b_h1;", conf)
        self.assertIn(p["networks"]["front"]["subnet"], conf)
        recs = {r["name"]: r for r in crapi_like()}
        real_env = {s["source"]: {k: "v$1" for k in s["env"]["copy"]} for s in p["services"]}
        for s in p["services"]:
            for k in s["env"]["regenerate"]:
                real_env[s["source"]][k] = SECRET
            for k in s["env"]["regenerate_in_value"]:
                real_env[s["source"]][k] = recs[s["source"]]["env"][k]
        c = I.render_compose(p, real_env, "/state")
        text = json.dumps(c)
        self.assertNotIn(SECRET, text)                             # 진짜 비밀값은 compose에 안 들어감 (주소 속 포함)
        self.assertNotIn("other-pass", text)
        self.assertIn("${XB_S1}", text)
        env = c["services"]["identity-b"]["environment"]
        self.assertEqual(env["DATABASE_URL"], "postgres://app:${XB_S1}@postgres:5432/app?sslmode=disable")
        self.assertEqual(env["DB_PASSWORD"], "${XB_S1}")           # 주소 속 비밀번호와 DB 비밀번호가 같은 새 값
        self.assertEqual(c["services"]["postgres-b"]["environment"]["POSTGRES_PASSWORD"], "${XB_S1}")
        self.assertEqual(env["CONN"], "Server=db;User Id=sa;Password=${XB_S1};")
        self.assertTrue(env["REDIS_URL"].startswith("redis://:${XB_S") and env["REDIS_URL"].endswith("@cache:6379/0"))
        self.assertIn("v$$1", text)                                # $ 는 compose 변수로 안 읽히게
        for name, svc in c["services"].items():
            self.assertNotIn("ports", svc)                         # 바깥에 포트를 열지 않음
        for net in c["networks"].values():
            self.assertTrue(net["internal"])
        for s in p["services"]:
            self.assertEqual(s["aliases"], c["services"][s["name"]]["networks"][p["networks"]["replica"]["name"]]["aliases"])
        b = I.render_b_files(p)["b_http.conf"]
        self.assertIn("server %s:80 resolve;" % p["front"]["name"], b)

    def test_embedded_secret_spans(self):
        self.assertEqual([], I.embedded_secrets("http://crapi-web:8080/api"))
        self.assertEqual([], I.embedded_secrets("https://user@host/x"))           # 비밀번호 없는 사용자 이름
        self.assertEqual(["p"], [x for _, _, x in I.embedded_secrets("mongodb://u:p@h1/db")])
        self.assertEqual(["pw"], [x for _, _, x in I.embedded_secrets("Host=a;Pwd=pw")])

    def test_nginx_version(self):
        sv = make_survey(crapi_like())
        p = make_plan(sv)
        codes = lambda: [r["code"] for r in I.check_plan(p, sv)]
        self.assertIn("nginx_version_unknown", codes())
        sv["source"]["nginx_version"] = "1.25.5"
        self.assertIn("nginx_old", codes())
        sv["source"]["nginx_version"] = "1.27.5"
        self.assertNotIn("nginx_old", codes())

    def test_nginx_hooks(self):
        d = os.path.join(os.path.dirname(__file__), "..", "..", "nginx")
        parts = [os.path.join(d, "nginx.conf")] + \
                [os.path.join(d, "xetra", "xetra_%s.conf" % k) for k in ("http", "server", "location")]
        local = ""
        for f in parts:
            with open(f, encoding="utf-8") as fh:
                local += fh.read() + "\n"
        self.assertEqual([], I.nginx_hooks_missing(local))               # 저장소의 nginx 설정에는 다 있음
        self.assertEqual(6, len(I.nginx_hooks_missing(NGINX)))           # 직접 쓴 설정: 하나도 없음
        self.assertEqual(6, len(I.nginx_hooks_missing("")))
        # 한 줄만 빼거나 주석으로 막으면 그 자리만 알려 줌
        for line, word in (("include /etc/nginx/xetra/b/*_http.conf;", "*_http.conf"),
                           ("include /etc/nginx/xetra/b/*_server.conf;", "*_server.conf"),
                           ("include /etc/nginx/xetra/b/*_location.conf;", "*_location.conf"),
                           ("$xetra_used_bait_token {", "$xetra_used_bait_token"),
                           ("map $proxy_host $xetra_shadow {", "map $proxy_host $xetra_shadow"),
                           ('"shadow":$xetra_shadow,', '"shadow":$xetra_shadow')):
            self.assertEqual(1, local.count(line), line)
            commented = "\n".join("# " + x if line in x else x for x in local.splitlines())
            for changed in (local.replace(line, ""), commented):
                miss = I.nginx_hooks_missing(changed)
                self.assertEqual(1, len(miss), (line, miss))
                self.assertIn(word, miss[0])

    def test_nginx_hooks_in_check(self):
        sv = make_survey(crapi_like())
        p = make_plan(sv)
        errs = lambda: [r["code"] for r in I.check_plan(p, sv) if r["level"] == "error"]
        self.assertNotIn("nginx_hook_missing", errs())       # 이 칸이 없는 예전 조사서, compose 파일만 본 조사서
        sv["source"]["nginx_hooks_missing"] = []
        self.assertNotIn("nginx_hook_missing", errs())
        sv["source"]["nginx_hooks_missing"] = I.nginx_hooks_missing(NGINX)
        self.assertEqual(6, errs().count("nginx_hook_missing"))

    def test_compose_file_private(self):
        import tempfile
        f = os.path.join(tempfile.mkdtemp(), "c.json")
        I.save_private({"a": 1}, f)
        self.assertEqual(0o600, os.stat(f).st_mode & 0o777)



class BaitPrefix(unittest.TestCase):
    def test_reads_prefix_from_bait_plan(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(I.bait_prefix(d), I.BAIT_PREFIX)            # 계획서가 없으면 기본값
            with open(os.path.join(d, "bait.json"), "w") as f:
                json.dump({"names": {"token_prefix": "svc_"}}, f)
            self.assertEqual(I.bait_prefix(d), "svc_")
        self.assertEqual(I.bait_prefix(None), I.BAIT_PREFIX)

    def test_default_prefix_matches_repo_default_plan(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "..", "config", "bait.default.json")) as f:
            self.assertEqual(json.load(f)["names"]["token_prefix"], I.BAIT_PREFIX)

if __name__ == "__main__":
    unittest.main()


class RouteTest(unittest.TestCase):
    """복제 서버로 보내는 기준 (docs/SHADOW.md 2-6)"""

    def test_default_plan_is_source(self):
        p = make_plan(make_survey(crapi_like()))
        self.assertEqual(p["route"], {"mode": "source", "source_var": "remote_addr", "idle_s": 900, "max_s": 10800})
        codes = {r["code"]: r["level"] for r in I.check_plan(p)}
        self.assertEqual(codes.get("route_source"), "warn")        # 실제 IP 설정을 운영자가 확인

    def test_old_plan_is_request(self):
        p = make_plan(make_survey(crapi_like()))
        del p["route"]
        self.assertEqual(I.route_of(p)["mode"], "request")
        f = I.render_b_files(p)
        self.assertEqual(set(f), {"b_http.conf", "b_server.conf", "b_location.conf"})
        self.assertIn("map $uri $xetra_src_marked", f["b_http.conf"])
        self.assertNotIn("js_", f["b_http.conf"] + f["b_server.conf"])

    def test_source_files(self):
        p = make_plan(make_survey(crapi_like()))
        p["route"]["idle_s"], p["route"]["max_s"] = 600, 3600
        f = I.render_b_files(p)
        self.assertEqual(set(f), set(I.B_FILES))
        for text in f.values():
            self.assertNotIn("{{", text)
        h, sv = f["b_http.conf"], f["b_server.conf"]
        self.assertIn("js_set $xetra_src_marked xetra_src.marked;", h)
        self.assertIn("timeout=3600s", h)
        self.assertIn("listen 127.0.0.1:18081;", h)               # 상태 주소는 컨테이너 안에서만
        self.assertIn('"$xetra_used_bait_token|$xetra_src_marked|$uri" $xetra_to_b', h)
        self.assertIn("set $xetra_src_on $xetra_src_marked;", sv)   # 미끼 주소 요청에서도 먼저 계산
        self.assertIn("proxy_set_header X-B-Key $xetra_used_bait_token;", sv)
        self.assertEqual(json.loads(f["route.json"]), {"source_var": "remote_addr", "idle_s": 600, "max_s": 3600})
        self.assertIn("export default { marked, status, clear }", f["b_src.js"])

    def test_route_map_order(self):
        """$xetra_to_b map: 내부 주소는 0, 열쇠 있으면 1, 표시된 출처면 1, 나머지 0 (nginx는 위에서부터 첫 일치)"""
        import re
        h = I.render_b_files(make_plan(make_survey(crapi_like())))["b_http.conf"]
        body = h[h.index("$xetra_to_b {"):]
        rules = re.findall(r'"(~[^"]+)"\s+(\d);', body[:body.index("}")])
        def to_b(key, marked, uri):
            v = "%s|%s|%s" % (key, marked, uri)
            for rx, out in rules:
                if re.search(rx[1:], v):
                    return int(out)
            return 0
        self.assertEqual(to_b(1, 0, "/api/Users"), 1)
        self.assertEqual(to_b(0, 1, "/api/Users"), 1)
        self.assertEqual(to_b(0, 0, "/api/Users"), 0)
        self.assertEqual(to_b(1, 1, "/__xb"), 0)
        self.assertEqual(to_b(0, 1, "/__xb"), 0)

    def test_route_check(self):
        p = make_plan(make_survey(crapi_like()))
        bad = copy.deepcopy(p)
        bad["route"]["source_var"] = "remote_addr; evil"
        bad["route"]["idle_s"] = 5
        codes = [r["code"] for r in I.check_plan(bad) if r["level"] == "error"]
        self.assertIn("route_source_var", codes)
        self.assertIn("route_time", codes)
        bad = copy.deepcopy(p)
        bad["route"] = {"mode": "cookie"}
        self.assertIn("route_mode", [r["code"] for r in I.check_plan(bad) if r["level"] == "error"])
        req = make_plan(make_survey(crapi_like()))
        req["route"] = {"mode": "request"}
        self.assertNotIn("route_source", [r["code"] for r in I.check_plan(req)])

    def test_published_url(self):
        nc = {"NetworkSettings": {"Ports": {"8080/tcp": [{"HostIp": "10.0.0.5", "HostPort": "8080"}]}}}
        self.assertEqual(I.published_url(nc), "http://10.0.0.5:8080")
        nc = {"NetworkSettings": {"Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8081"}],
                                            "443/tcp": [{"HostIp": "", "HostPort": "8443"}]}}}
        self.assertEqual(I.published_url(nc), "http://127.0.0.1:8081")
        nc = {"NetworkSettings": {"Ports": {"8080/tcp": None, "9000/tcp": None}}}
        self.assertIsNone(I.published_url(nc))
