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
            env={"DB_HOST": "postgres", "DB_PASSWORD": SECRET, "SMTP_PASS": "", "API_GATEWAY_URL": "http://127.0.0.1:9"}),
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
    return {"kind": "xetra-replica-survey", "made_at": "t", "source": {"mode": "test"},
            "target": {"service": target, "host": target, "port": port},
            "related": [{"service": n, "why": why[n]} for n in why],
            "services": {r["name"]: I.public_record(r, names) for r in rel},
            "secret_groups": I.secret_groups(rel),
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
        self.assertEqual(sv["services"]["identity"]["env_service_refs"], {"DB_HOST": ["postgres"]})
        self.assertIn("API_GATEWAY_URL", sv["services"]["identity"]["env_url_names"])

    def test_secret_groups(self):
        g = I.secret_groups(crapi_like())
        self.assertEqual(g["identity"]["DB_PASSWORD"], g["postgres"]["POSTGRES_PASSWORD"])
        self.assertNotIn("SMTP_PASS", g.get("identity", {}))       # 비어 있는 값은 그대로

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
        real_env = {s["source"]: {k: "v$1" for k in s["env"]["copy"]} for s in p["services"]}
        for s in p["services"]:
            for k in s["env"]["regenerate"]:
                real_env[s["source"]][k] = "REAL-SECRET"
        c = I.render_compose(p, real_env, "/state")
        text = json.dumps(c)
        self.assertNotIn("REAL-SECRET", text)                      # 진짜 비밀값은 compose에 안 들어감
        self.assertIn("${XB_S1}", text)
        self.assertIn("v$$1", text)                                # $ 는 compose 변수로 안 읽히게
        for name, svc in c["services"].items():
            self.assertNotIn("ports", svc)                         # 바깥에 포트를 열지 않음
        for net in c["networks"].values():
            self.assertTrue(net["internal"])
        for s in p["services"]:
            self.assertEqual(s["aliases"], c["services"][s["name"]]["networks"][p["networks"]["replica"]["name"]]["aliases"])
        b = I.tmpl("b_http.conf", FRONT=p["front"]["name"])
        self.assertIn("server %s:80 resolve;" % p["front"]["name"], b)


if __name__ == "__main__":
    unittest.main()
