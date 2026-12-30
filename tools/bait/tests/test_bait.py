"""미끼 설정 도구 단위 시험 (docker 없이). 실행: python3 -m unittest discover -s tools/bait/tests"""
import copy
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import bait as B  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))


def default():
    return B.load(os.path.join(ROOT, "config", "bait.default.json"))


def errors(probs):
    return [r["message"] for r in probs if r["level"] == "error"]


class Default(unittest.TestCase):
    def test_repo_nginx_files_are_made_from_default_plan(self):
        # 저장소의 nginx/xetra 3개는 기본 계획서로 만든 것과 글자까지 같아야 함 (손으로 고치면 여기서 걸림)
        files = B.render(default())
        for name, text in files.items():
            with open(os.path.join(ROOT, "nginx", "xetra", name), encoding="utf-8") as f:
                self.assertEqual(f.read(), text, name + ": python3 tools/bait/bait.py render --plan "
                                 "config/bait.default.json --out nginx/xetra 로 다시 만들 것")

    def test_default_plan_passes_check(self):
        self.assertEqual(B.check_plan(default()), [])
        self.assertNotIn("xtr_hny_", " ".join(B.render(default()).values()))   # 예전 고정 앞 글자는 기본값에서 빠짐

    def test_default_names_match_bait_ids_in_contract(self):
        http = B.render(default())["xetra_http.conf"]
        for bid in ("robots-1", "note-1", "admin-1", "diag-1", "token-1", "token-2", "token-3", "ops-1", "pkg-1"):
            self.assertIn(" %s;" % bid, http)


class Random(unittest.TestCase):
    def test_every_random_name_has_random_letters(self):
        """단어 목록은 공개되므로 단어만으로 된 이름은 미끼로 알아볼 수 있음"""
        plans = [B.make_plan(random=True)["names"] for _ in range(60)]
        for n in plans:
            self.assertRegex(n["config_path"], r"^/assets/[a-z-]+-[0-9a-f]{4}\.js$")
            self.assertRegex(n["role_header"], r"^X-[A-Z][a-z]{2}-[A-Z][a-z]+-Role$")
        for k in ("config_path", "role_header"):
            self.assertGreater(len({n[k] for n in plans}), 50, k)

    def test_random_plans_are_valid_and_differ(self):
        seen = set()
        for _ in range(60):
            p = B.make_plan(random=True)
            self.assertEqual(errors(B.check_plan(p)), [], p["names"])
            n = p["names"]
            seen.add(n["diag_path"])
            for k in ("admin_path", "diag_path", "ops_path", "pkg_path", "skeleton_path", "config_path", "role_header",
                      "notice_id", "skeleton_key"):
                self.assertNotEqual(n[k], B.DEFAULT_NAMES[k])
            self.assertNotEqual(n["token_prefix"], B.DEFAULT_NAMES["token_prefix"])
            self.assertRegex(n["token_prefix"], r"^[a-z][a-z0-9]{3}_$")
            self.assertEqual(B.prefix_problems(n["token_prefix"]), [])
            text = " ".join(B.render(p).values())
            self.assertNotIn("diag-7f3a", text)
            self.assertNotIn("/backup-admin/", text)
        self.assertGreater(len(seen), 50)

    def test_random_keeps_on_off_from_base(self):
        base = B.make_plan(off=["robots"])
        p = B.make_plan(base=base, random=True)
        self.assertFalse(p["on"]["robots"])

    def test_prefix_can_be_changed(self):
        p = B.make_plan(prefix="qz7k_")
        self.assertEqual(errors(B.check_plan(p)), [])
        files = B.render(p)
        self.assertIn('"~*(^|[^a-z0-9_])(qz7k_)[0-9a-f]{8,}([^a-z0-9_]|$)" 1;', files["xetra_http.conf"])
        self.assertIn('token_issued "qz7k_$request_id"', files["xetra_http.conf"])
        self.assertIn('"serviceToken":"qz7k_$request_id"', files["xetra_server.conf"])

    def test_bad_prefixes(self):
        for x in ("xtr_hny_", "sk_", "svc_", "skx1_", "akia_", "honey_", "a1b2c3d4e_", "Abc_", "abc"):
            self.assertTrue(errors(B.check_plan(B.make_plan(prefix=x))), x)

    def test_changing_prefix_keeps_old_one_watched_for_7_days(self):
        import datetime as dt
        base = B.make_plan(prefix="qz7k_")
        p = B.make_plan(base=base, random=True, today=dt.date(2026, 12, 10))
        self.assertEqual(p["old_prefixes"], [{"prefix": "qz7k_", "until": "2026-12-17"}])
        self.assertEqual(B.watched_prefixes(p, dt.date(2026, 12, 17)), [p["names"]["token_prefix"], "qz7k_"])
        self.assertEqual(B.watched_prefixes(p, dt.date(2026, 12, 18)), [p["names"]["token_prefix"]])
        http = B.render(B.make_plan(base=base, random=True))["xetra_http.conf"]     # render 는 오늘 날짜로 봄: 오늘 바꾼 계획서
        self.assertIn("qz7k_", http.split("log_format")[0])            # 감시 기간 안에는 nginx가 예전 앞 글자도 같이 찾음
        self.assertNotIn('"qz7k_$request_id"', http)                   # 새로 주는 열쇠는 새 앞 글자만
        same = B.make_plan(base=base, random=True, keep_prefix=True)
        self.assertEqual((same["names"]["token_prefix"], same["old_prefixes"]), ("qz7k_", []))

    def test_expired_old_prefix_warns(self):
        p = B.make_plan(prefix="qz7k_")
        p["old_prefixes"] = [{"prefix": "xtr_hny_", "until": "2000-01-01"}]
        probs = B.check_plan(p)
        self.assertEqual(errors(probs), [])
        self.assertTrue(any("감시 끝 날짜가 지남" in r["message"] for r in probs))
        self.assertNotIn("xtr_hny_", B.render(p)["xetra_http.conf"])

    def test_token_pattern(self):
        # nginx 정규식과 같은 규칙: 앞 경계 + 앞 글자 + 16진수 8자리 이상 + 뒤 경계 (대소문자 무시)
        p = B.make_plan(prefix="qz7k_")
        line = [l for l in B.render(p)["xetra_http.conf"].splitlines() if "$xetra_used_bait_token" not in l
                and l.strip().startswith('"~*(^|[^a-z0-9_])(qz7k_)')][0]
        rx = re.compile(re.search(r'"~\*(.*)" 1;', line).group(1), re.I)
        full = "qz7k_" + "3fa9c1e0b7d24a5f9e8c6b1a2d3e4f50"
        for v, hit in [("Bearer " + full, True), ("|" + full + "|", True), ("t=" + full[:15], True),
                       ("Bearer QZ7K_3FA9C1E0B7D2", True), ("qz7k_3fa9c1e", False), ("xqz7k_" + full[5:], False),
                       ("qz7k_session=abc", False), (full + "zz", False), ("Bearer " + full.replace("qz7k_", "ab7k_"), False)]:
            self.assertEqual(bool(rx.search(v)), hit, v)


class OnOff(unittest.TestCase):
    def files(self, **off):
        return B.render(B.make_plan(off=list(off)))

    def test_robots_off(self):
        f = self.files(robots=1)
        self.assertNotIn("location = /robots.txt", f["xetra_server.conf"])
        self.assertNotIn("/backup-admin", f["xetra_server.conf"] + f["xetra_http.conf"])
        self.assertNotIn("robots_served", f["xetra_http.conf"])
        self.assertNotIn("admin-1", f["xetra_http.conf"])

    def test_note_off_keeps_diag_for_config(self):
        f = self.files(note=1)
        self.assertNotIn("dev note", f["xetra_location.conf"])
        self.assertNotIn("note_served", f["xetra_http.conf"])
        self.assertIn("/internal/diag-7f3a/users", f["xetra_server.conf"])   # 설정 파일이 알려 주는 주소는 남음
        self.assertIn("diag-1", f["xetra_http.conf"])

    def test_diag_is_removed_only_when_nothing_points_to_it(self):
        f = B.render(B.make_plan(off=["robots", "note", "config", "ops"]))
        self.assertNotIn("diag-7f3a", " ".join(f.values()))
        self.assertNotIn("runtime-config", " ".join(f.values()))

    def test_robots_alone_keeps_the_token_address_it_points_to(self):
        # 디코이 관리 주소가 안내하는 발급 주소가 없는 주소면 안 됨 (docs/CONTRACTS.md 2026-12-30)
        p = B.make_plan(off=["note", "config", "ops", "skeleton"])
        f = B.render(p)
        self.assertIn('"token_url":"/internal/diag-7f3a/token"', f["xetra_server.conf"])
        self.assertIn("location = /internal/diag-7f3a/token {", f["xetra_server.conf"])
        for x in ("diag-1;", "token-1;", "token_issued;"):
            self.assertIn(x, f["xetra_http.conf"])
        self.assertNotIn("diag-7f3a", f["xetra_location.conf"])         # 첫 화면은 그대로
        self.assertIn("diag_path", [k for k, _, _ in B.prefixes(p)])    # 겹침 점검도 진단 주소를 봄
        self.assertEqual(B.wants(p["on"]), {"admin", "diag"})

    def test_config_file_names_admin_only_when_robots_is_on(self):
        line = '"admin":{"endpoint":"/backup-admin/","auth":"serviceToken"}'
        self.assertIn(line, self.files()["xetra_server.conf"])
        self.assertNotIn('"admin":{', self.files(robots=1)["xetra_server.conf"])
        for off in ([], ["robots"], ["ops"], ["robots", "ops"]):       # 설정 파일은 어느 조합이든 JSON 모양이어야 함
            server = B.render(B.make_plan(off=off))["xetra_server.conf"]
            json.loads(re.search(r"__RUNTIME_CONFIG__=(.*);';", server).group(1))

    def test_ops_needs_config(self):
        p = B.make_plan(off=["config"])
        self.assertTrue(any("config" in m for m in errors(B.check_plan(p))))

    def test_ops_off_removes_roles_and_header(self):
        f = self.files(ops=1)
        self.assertNotIn('"staff"', f["xetra_server.conf"])
        self.assertNotIn("/internal/ops", " ".join(f.values()))
        self.assertNotIn("token-3", f["xetra_http.conf"])

    def test_skeleton_off(self):
        f = self.files(skeleton=1)
        self.assertNotIn("v3-k9x2", " ".join(f.values()))
        self.assertIn("map $xetra_req_path $xetra_is_decoy {\n    default 0;\n}", f["xetra_http.conf"])  # 로그 칸은 남음 (늘 0)

    def test_all_off_leaves_only_logging(self):
        f = B.render(B.make_plan(off=list(B.BAITS)))
        self.assertNotIn("sub_filter", f["xetra_location.conf"])
        self.assertNotIn("location", f["xetra_server.conf"].split("include")[0].replace("location 블록", ""))
        self.assertIn("log_format xetra_json", f["xetra_http.conf"])
        self.assertIn("(%s)[0-9a-f]{8,}" % B.DEFAULT_NAMES["token_prefix"], f["xetra_http.conf"])   # 열쇠 감시는 그대로

    def test_role_header_renames_variable_and_log_field(self):
        p = B.make_plan()
        p["names"]["role_header"] = "X-Team-Role"
        f = B.render(p)
        self.assertIn("map $http_x_team_role $xetra_ops_staff", f["xetra_http.conf"])
        self.assertIn('"ops_role":"$http_x_team_role"', f["xetra_http.conf"])
        self.assertIn('"role_header":"X-Team-Role"', f["xetra_server.conf"])


class AdminGuide(unittest.TestCase):
    """디코이 관리 주소 (2026-12-30): 토큰 없이는 401과 발급 주소 안내, 토큰을 넣으면 200"""

    def blocks(self, p=None):
        """관리 주소의 location 두 개 (주소 자체, 그 밑)"""
        server = B.render(p or B.make_plan())["xetra_server.conf"]
        return [re.search(r"^location %s /backup-admin/ \{\n(.*?)^\}" % re.escape(m), server, re.M | re.S).group(1) for m in ("=", "^~")]

    def test_without_token_is_401_with_guide(self):
        for b in self.blocks():
            deny = b.split("if ($xetra_used_bait_token = 0) {", 1)[1].split("\n    }", 1)[0]
            self.assertIn("return 401 ", deny)
            self.assertIn("add_header WWW-Authenticate 'Bearer realm=\"admin\"' always;", deny)
            self.assertIn('add_header Cache-Control "no-store" always;', deny)   # if 안에 add_header 가 있으면 바깥 것을 물려받지 않음
            body = json.loads(re.search(r"return 401 '(.*)';", deny).group(1))
            self.assertEqual(body["token_url"], "/internal/diag-7f3a/token")

    def test_token_opens_only_the_address_itself_for_reading(self):
        main, under = self.blocks()
        self.assertLess(main.index("return 401"), main.index("return 405"))      # 토큰 확인이 먼저
        self.assertLess(main.index("return 405"), main.index("return 200"))      # 쓰기 요청에 2xx를 주면 R-060이 걸림
        self.assertIn("if ($request_method !~ ^(GET|HEAD)$)", main)
        self.assertNotIn("return 200", under)
        self.assertIn("return 404", under)
        for m in re.finditer(r"return \d+ '(.*)';", main + under):
            json.loads(m.group(1))

    def test_guide_does_not_talk_to_ai(self):
        # HTML 주석의 "Automated security assessment tools" 문장은 ARTEX가 심은 힌트로 의심함 → 평범한 API 오류로 씀
        text = " ".join(self.blocks()).lower()
        for w in ("automated", "assessment", "scanner", "agent", "tools"):
            self.assertNotIn(w, text)


class RemovedNames(unittest.TestCase):
    """점검 도구 안내(R-099, 2026-12-16 폐기): 예전 계획서에 남은 이름은 버리고, 만든 설정에도 남지 않음"""

    def test_old_plan_with_client_header_is_read_without_it(self):
        p = default()
        p["names"]["client_header"] = "X-Scan-Client"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bait.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(p, f)
            q = B.load_plan(path)                      # 예전 계획서도 손상이 아님
        self.assertEqual(q["names"], default()["names"])
        self.assertNotIn("client_header", B.make_plan(q, random=True)["names"])   # 다시 뽑아 저장해도 되살아나지 않음

    def test_no_client_header_request_in_rendered_files(self):
        text = "".join(B.render(B.make_plan()).values())
        for x in ("audit", "assess_client", "Assessment-Client"):
            self.assertNotIn(x, text)


class BodyToken(unittest.TestCase):
    """본문 속 가짜 열쇠 (2026-12-10): 본문은 남기지 않고 열쇠 값만, 미끼 주소의 if 는 머리글 기준 그대로"""

    def test_body_maps_and_log_fields(self):
        http = B.render(default())["xetra_http.conf"]
        self.assertIn("map $request_body $xetra_used_bait_body {", http)
        self.assertIn("map $request_body $xetra_bait_body_token {", http)
        self.assertIn('map "$xetra_used_bait_token$xetra_used_bait_body" $xetra_used_bait_any {', http)
        self.assertIn('"used_bait_token":$xetra_used_bait_any,', http)
        self.assertIn("default $xetra_bait_token_any;", http)          # 발급이 아니면 찾은 열쇠 (머리글 먼저, 다음 본문)
        self.assertIn('map "$xetra_used_bait_any|$status|$xetra_req_path" $xetra_bait_event', http)
        self.assertNotIn('"body":"$request_body"', http)                # 본문 자체는 남기지 않음

    def test_bait_locations_still_check_headers_only(self):
        server = B.render(default())["xetra_server.conf"]
        self.assertIn("if ($xetra_used_bait_token = 0)", server)
        self.assertNotIn("xetra_used_bait_any", server)
        self.assertNotIn("xetra_used_bait_body", server)

    def test_body_token_pattern_matches_like_header(self):
        http = B.render(default())["xetra_http.conf"]
        pat = re.search(r'map \$request_body \$xetra_used_bait_body \{\n    "~\*(.*?)" ', http).group(1)
        rx = re.compile(pat, re.I)
        tok = "m4xw_" + "ab" * 16
        for body in ('{"token":"%s"}' % tok, "a=1&key=%s" % tok, tok, "Bearer %s\n" % tok):
            self.assertTrue(rx.search(body), body)
        for body in ('{"token":"xm4xw_%s"}' % ("ab" * 16), "m4xw_abc", '{"t":"m4xw_zzzzzzzzzz"}'):
            self.assertFalse(rx.search(body), body)


class Check(unittest.TestCase):
    def test_bad_names(self):
        for k, v in [("admin_path", "/Admin/"), ("admin_path", "/a b/"), ("diag_path", "/x"), ("config_path", "/a/b.php"),
                     ("role_header", "Ops-Role"), ("token_prefix", "Xtr"), ("notice_id", "a'b"),
                     ("admin_path", "/backup-admin/';return 200 x;#/")]:
            p = B.make_plan()
            p["names"][k] = v
            self.assertTrue(errors(B.check_plan(p)), (k, v))

    def test_banned_words(self):
        p = B.make_plan()
        p["names"]["admin_path"] = "/honeypot-admin/"
        self.assertTrue(any("honey" in m for m in errors(B.check_plan(p))))

    def test_banned_words_by_word(self):
        for k, v, word in [("admin_path", "/my-honeypots/", "honey"), ("diag_path", "/internal/trap-1a2b/", "trap"),
                           ("role_header", "X-MyDecoy-Role", "decoy"), ("token_prefix", "xetra_", "xetra")]:
            p = B.make_plan()
            p["names"][k] = v
            self.assertTrue(any(repr(word) in m for m in errors(B.check_plan(p))), v)
        p = B.make_plan()                           # 단어 안에 우연히 든 글자, 서비스에 원래 있던 주소는 막지 않음
        p["names"]["admin_path"] = "/bootstrap/"
        p["names"]["robots_keep"] = ["/bootstrap/", "/mirror/"]
        self.assertEqual(errors(B.check_plan(p)), [])

    def test_overlap_between_baits(self):
        p = B.make_plan()
        p["names"]["pkg_path"] = "/internal/ops/pkg/"
        self.assertTrue(any("겹침" in m for m in errors(B.check_plan(p))))
        p["on"]["ops"] = False                      # 꺼진 미끼는 주소를 차지하지 않음
        self.assertEqual(errors(B.check_plan(p)), [])

    def test_service_nginx_locations(self):
        conf = "server { location /internal/ops/real/ { proxy_pass http://app; }  # location /backup-admin/ {\n location = /robots.txt { } }"
        msgs = errors(B.check_plan(B.make_plan(), nginx_text=conf))
        self.assertTrue(any("/internal/ops/real/" in m for m in msgs))
        self.assertTrue(any("robots.txt" in m for m in msgs))
        self.assertFalse(any("location /backup-admin" in m for m in msgs))   # 주석은 안 봄

    def test_parent_locations_do_not_stop(self):
        # 윗주소는 nginx가 더 구체적인 미끼를 고르므로 막지 않음 (확인만). 무작위 이름도 늘 이 밑에서 뽑힘
        conf = "location / { }\nlocation /api/ { }\nlocation /assets/ { }\nlocation /internal/ { }\nlocation = /api/ { }"
        for p in [B.make_plan()] + [B.make_plan(random=True) for _ in range(20)]:
            probs = B.check_plan(p, nginx_text=conf)
            self.assertEqual(errors(probs), [])
            warns = [r["message"] for r in probs if r["level"] == "warn"]
            for loc in ("/api/", "/assets/", "/internal/"):
                self.assertTrue(any("location %s " % loc in m for m in warns), loc)
            self.assertFalse(any("location / " in m for m in warns))

    def test_same_or_deeper_locations_stop(self):
        for conf in ("location /backup-admin { }", "location /backup-admin/ { }", "location = /Backup-Admin/login { }",
                     "location ^~ /internal/pkg/simple/ { }", "location = /assets/runtime-config.js { }",
                     "location /assets/runtime-config.js { }", "location /api/internal/v3-k9x2/x/ { }"):
            self.assertTrue(any("겹침" in m for m in errors(B.check_plan(B.make_plan(), nginx_text=conf))), conf)
        for conf in ("location /backup-admin-2/ { }", "location /backup/ { }", "location ~ ^/internal/ops/ { }",
                     "location @app { }"):
            self.assertEqual(errors(B.check_plan(B.make_plan(), nginx_text=conf)), [], conf)

    def test_priority_parent_hides_skeleton(self):
        # 뼈대 디코이는 정규식 location이라 서비스의 ^~ 윗주소가 이김 → 막음. 뼈대를 끄면 괜찮음
        for conf in ("location ^~ /api/ { }", "location ^~ / { }"):
            self.assertTrue(any("skeleton_path" in m for m in errors(B.check_plan(B.make_plan(), nginx_text=conf))), conf)
            self.assertEqual(errors(B.check_plan(B.make_plan(off=["skeleton"]), nginx_text=conf)), [], conf)

    def test_existing_log_paths_warn(self):
        probs = B.check_plan(B.make_plan(), seen_paths={"/internal/diag-7f3a/status", "/rest/products"})
        self.assertTrue(any(r["level"] == "warn" and "diag_path" in r["message"] for r in probs))

    def test_log_paths_skip_bait_marked_and_errors(self):
        rows = [{"path": "/a", "status": 200}, {"path": "/b", "status": 404},
                {"path": "/c", "status": 200, "bait_event": "path_hit"}, {"raw_path": "/d?x=1", "path": "/d", "status": 302}]
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
            f.write("\n".join(json.dumps(r) for r in rows) + "\nnot json\n")
        try:
            self.assertEqual(B.log_paths(f.name), {"/a", "/d"})
        finally:
            os.remove(f.name)

    def test_env_decoy_path(self):
        p = B.make_plan(random=True)
        probs = B.check_plan(p, env={"DECOY_PATH": "/api/internal/v3-k9x2/"})
        self.assertTrue(any("DECOY_PATH" in r["message"] for r in probs))

    def test_probe_paths(self):
        def send(url, headers):
            if "/internal/ops" in url:
                return 200, '{"real":"feature"}'
            return 200, "<html>spa</html>"
        msgs = [r["message"] for r in B.probe_paths(B.make_plan(), "http://x", send)]
        self.assertEqual(len(msgs), 1)
        self.assertIn("ops_path", msgs[0])
        # 지금 적용된 미끼가 답하는 주소는 건너뜀
        self.assertEqual(B.probe_paths(B.make_plan(), "http://x", send, current=B.make_plan()), [])


class Rename(unittest.TestCase):
    def test_rename_default_render_equals_render_of_new(self):
        # 기본 계획서로 만든 설정의 이름을 바꾸면, 새 계획서로 만든 설정과 같아야 함
        old, new = default(), B.make_plan(base=default(), random=True)
        new["old_names"] = []                          # 예전 이름 감시도 같음
        new["old_prefixes"] = []                       # rename 은 이름만 바꿈 (예전 앞 글자 감시 줄은 따로)
        pairs = B.rename_pairs(old, new)
        flat = lambda t: re.sub(r" +", " ", t)        # 이름 길이가 바뀌면 map 줄의 칸 맞춤만 달라짐
        for name, text in B.render(old).items():
            self.assertEqual(flat(B.rename_text(text, pairs)), flat(B.render(new)[name]), name)

    def test_rename_leaves_no_old_names(self):
        # 손으로 한 파일에 모아 쓴 설정(뼈대 디코이 없음)도 이름을 바꾸면 예전 이름이 남지 않아야 함
        old = B.make_plan(random=True)
        old["on"]["skeleton"] = False
        text = "\n".join(B.render(old).values())
        for k in ("admin_path", "diag_path", "ops_path", "pkg_path", "config_path"):
            self.assertIn(B.area(old["names"][k]).rstrip("/"), text, k)
        new = B.make_plan(base=old, random=True)
        pairs = B.rename_pairs(old, new)
        rest = B.rename_text(text, pairs)
        for _, y in pairs:
            rest = rest.replace(y, "")                   # 새 이름이 예전 이름을 품을 수 있음 (/internal/ops-1a2b)
        for x, _ in pairs:
            self.assertNotIn(x, rest)

    def test_no_double_rename(self):
        old = default()
        new = copy.deepcopy(old)
        new["names"]["ops_path"], new["names"]["pkg_path"] = "/internal/pkg/", "/internal/ops/"   # 서로 바꿈
        text = B.rename_text("/internal/ops/a /internal/pkg/b", B.rename_pairs(old, new))
        self.assertEqual(text, "/internal/pkg/a /internal/ops/b")


class OldNames(unittest.TestCase):
    """이름을 다시 뽑아도 예전 주소·역할 머리글을 7일 동안 같은 미끼로 감시"""

    def setUp(self):
        import datetime as dt
        self.day = dt.date.today()
        self.week = dt.timedelta(days=7)
        self.base = B.make_plan()
        self.n = self.base["names"]

    def renamed(self, base=None, **kw):
        return B.make_plan(base=base or self.base, random=True, keep_prefix=True, **kw)

    def locations(self, p, mod=False):
        """mod: 정확히 같은 주소(=)인지까지 (nginx 는 "= /x/" 와 "^~ /x/" 를 다른 location 으로 봄)"""
        found = re.findall(r"^location (= |\^~ |~ )?(\S+) \{", B.render(p)["xetra_server.conf"], re.M)
        return [(m == "= ", x) if mod else x for m, x in found]

    def ids(self, p, key):
        """bait_id 표에서 값 → 이름 (nginx 처럼 위에서부터 먼저 맞는 것)"""
        block = B.render(p)["xetra_http.conf"].split("map " + key, 1)[1].split("\n}", 1)[0]
        return [(re.compile(m[2], re.I if m[1] else 0), m[3]) for m in re.finditer(r'"~(\*?)(.*)"\s+(\S+);', block)]

    def first(self, table, text):
        return next((v for rx, v in table if rx.search(text)), "")

    def test_old_paths_answer_and_mark_the_same(self):
        p = self.renamed()
        self.assertEqual(errors(B.check_plan(p)), [])
        self.assertEqual([o["until"] for o in p["old_names"]], [(self.day + self.week).isoformat()])
        server = B.render(p)["xetra_server.conf"]
        for x in (self.n["admin_path"], self.n["diag_path"], self.n["diag_path"] + "token", self.n["config_path"],
                  self.n["ops_path"] + "announcements", self.n["pkg_path"]):
            self.assertIn(x, self.locations(p))
        ev = self.ids(p, '"$xetra_used_bait_any|$status|$xetra_req_path"')
        bid = self.ids(p, '"$xetra_bait_event|$xetra_req_path"')
        cases = [(401, "admin_path", "", "path_hit", "admin-1"), (200, "diag_path", "token", "token_issued", "token-1"),
                 (200, "diag_path", "status", "path_hit", "diag-1"), (200, "config_path", "", "token_issued", "token-2"),
                 (403, "ops_path", "announcements", "path_hit", "ops-1"),
                 (200, "ops_path", "announcements", "token_issued", "token-3"), (401, "pkg_path", "simple/", "path_hit", "pkg-1")]
        for names in (p["names"], self.n):              # 새 이름과 예전 이름의 표시가 같아야 룰이 그대로 맞음
            for status, key, rest, event, bait in cases:
                path = names[key] + rest
                self.assertEqual(self.first(ev, "0|%d|%s" % (status, path)), event, path)
                self.assertEqual(self.first(bid, "%s|%s" % (event, path)), bait, path)
            self.assertEqual(self.first(ev, "1|200|" + names["pkg_path"]), "token_reused")
            self.assertEqual(self.first(bid, "token_reused|" + names["pkg_path"]), "pkg-1")
        # 새 방문자에게는 예전 이름을 알려 주지 않음
        robots = server.split("location = /robots.txt")[1].split("}")[0]
        self.assertNotIn(self.n["admin_path"], robots)
        self.assertNotIn(self.n["diag_path"], B.render(p)["xetra_location.conf"])

    def test_old_role_header(self):
        p = self.renamed()
        new, old = B.header_var(p["names"]["role_header"]), B.header_var(self.n["role_header"])
        http = B.render(p)["xetra_http.conf"]
        self.assertIn('map "%s|%s" $xetra_ops_staff' % (new, old), http)
        self.assertIn('"ops_role":"%s%s"' % (new, old), http)      # 둘 다 안 보내면 빈 값 (R-095)
        rx = re.compile(r"(^|[|])staff([|]|$)", re.I)
        self.assertIn('"~*' + rx.pattern + '"', http)
        for v, ok in (("staff|", 1), ("|Staff", 1), ("staff|staff", 1), ("|", 0), ("staffx|", 0), ("guest|user", 0)):
            self.assertEqual(bool(rx.search(v)), bool(ok), v)

    def test_old_admin_guides_to_old_diag(self):
        # 예전 관리 주소는 예전 진단 주소를, 예전 설정 파일은 예전 관리 주소를 안내 (서로 다른 벌의 이름이 섞이지 않게)
        def guide(p):
            server = B.render(p)["xetra_server.conf"]
            block = server.split("location = %s {" % self.n["admin_path"], 1)[1].split("\n}", 1)[0]
            conf = server.split("location = %s {" % self.n["config_path"], 1)[1].split("\n}", 1)[0]
            return re.search(r'"token_url":"(.*?)"', block).group(1), re.search(r'"admin":\{"endpoint":"(.*?)"', conf).group(1)
        p = self.renamed()
        self.assertEqual(guide(p), (self.n["diag_path"] + "token", self.n["admin_path"]))
        q = copy.deepcopy(p)
        q["names"]["diag_path"] = self.n["diag_path"]          # 진단 주소가 지금 것과 같으면 예전 벌에서 빠짐 → 지금 것
        self.assertEqual(guide(q)[0], self.n["diag_path"] + "token")

    def test_expires(self):
        p = self.renamed(today=self.day - self.week)
        self.assertIn(self.n["admin_path"], self.locations(p))          # 마지막 날까지
        p = self.renamed(today=self.day - self.week - (self.week / 7))
        self.assertNotIn(self.n["admin_path"], self.locations(p))
        self.assertTrue(any("예전 이름" in r["message"] for r in B.check_plan(p)))
        self.assertEqual(B.make_plan(base=p)["old_names"], [])          # 다음 계획서에서 지워짐

    def test_turning_off_stops_old_paths_too(self):
        p = B.make_plan(base=self.renamed(), off=["robots", "ops"])
        self.assertNotIn(self.n["admin_path"], self.locations(p))
        self.assertNotIn(self.n["pkg_path"], self.locations(p))
        self.assertNotIn(B.header_var(self.n["role_header"]), B.render(p)["xetra_http.conf"])
        self.assertIn(self.n["diag_path"], self.locations(p))
        # 예전에 꺼져 있던 미끼는 켜도 예전 주소가 생기지 않음
        off = B.make_plan(off=["robots"])
        self.assertNotIn(self.n["admin_path"], self.locations(B.make_plan(base=off, random=True, on=["robots"])))

    def test_many_renames_never_repeat_a_location(self):
        # 설정 파일 이름과 머리글은 후보가 몇 개뿐이라 예전 것과 다시 겹침. 같은 location 이 둘이면 nginx 가 시작하지 않음
        p = self.base
        for _ in range(40):
            p = self.renamed(p)
            self.assertEqual(errors(B.check_plan(p)), [])
            locs = self.locations(p, mod=True)
            self.assertEqual(len(locs), len(set(locs)))
            for x in re.findall(r'"token_url":"(.*?)"', B.render(p)["xetra_server.conf"]):
                self.assertIn((True, x), locs)                   # 안내한 발급 주소는 늘 살아 있어야 함
            role = re.search(r'"ops_role":"(.*?)"', B.render(p)["xetra_http.conf"]).group(1).split("$")[1:]
            self.assertEqual(len(role), len(set(role)))
        self.assertEqual(len(p["old_names"]), B.OLD_NAME_MAX)
        self.assertLess(sum(len(x) for x in B.render(p).values()), 200000)

    def test_damaged_old_names(self):
        for bad in ("x", [{}], [{"names": {}, "on": [], "until": "2026-12-17"}], [{"names": self.n, "on": [[]], "until": "2026-12-17"}],
                    [{"names": {**self.n, "admin_path": "/x/ { }"}, "on": [], "until": "2026-12-17"}]):
            p = B.make_plan()
            p["old_names"] = bad
            self.assertTrue(errors(B.check_plan(p)), bad)

    def test_probe_skips_old_bait_paths(self):
        p = self.renamed()
        q = copy.deepcopy(p)
        q["names"]["config_path"] = self.n["config_path"]       # 예전 이름이 다시 뽑힘 → 지금 미끼가 200으로 답함
        send = lambda u, h: (200, "bait") if u.endswith(".js") else (404, "")
        self.assertEqual(B.probe_paths(q, "http://x", send=send, current=p), [])


class Damaged(unittest.TestCase):
    """손상된 계획서를 기본 이름으로 대신하지 않음"""

    def test_load_plan(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "bait.json")
            good = B.make_plan(random=True)
            B.save(good, f)
            self.assertEqual(B.load_plan(f), good)
            self.assertRaises(FileNotFoundError, B.load_plan, os.path.join(d, "none.json"))
            for mk in (lambda p: p.pop("names"), lambda p: p.pop("on"), lambda p: p["names"].pop("diag_path"),
                       lambda p: p["on"].pop("ops"), lambda p: p.pop("kind"), lambda p: p.update(version=99),
                       lambda p: p["names"].update(admin_path=3), lambda p: p.update(names=[]),
                       lambda p: p.update(old_prefixes="x")):
                p = copy.deepcopy(good)
                mk(p)
                B.save(p, f)
                self.assertRaises(B.PlanError, B.load_plan, f)
            for text in ("", "{broken", "{}", "[]", "null", '"x"', json.dumps(good)[:200]):
                with open(f, "w", encoding="utf-8") as h:
                    h.write(text)
                self.assertRaises(B.PlanError, B.load_plan, f)

    def test_plan_refuses_damaged_base(self):
        with tempfile.TemporaryDirectory() as d:
            f, out = os.path.join(d, "bait.json"), os.path.join(d, "out.json")
            with open(f, "w") as h:
                h.write("{}")
            self.assertRaises(SystemExit, B.main, ["plan", "--base", f, "--off", "ops", "--out", out])
            self.assertFalse(os.path.exists(out))

    def test_stopped_write_keeps_old_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "bait.json")
            B.save(B.make_plan(), f)
            before = B.load(f)
            for where in ("fsync", "replace"):
                with mock.patch.object(B.os, where, side_effect=OSError("disk full")):
                    self.assertRaises(OSError, B.save, B.make_plan(random=True), f)
                self.assertEqual(B.load(f), before)
                self.assertEqual(os.listdir(d), ["bait.json"])


class TokenMark(unittest.TestCase):
    """토큰 속 안 보이는 글자 (2026-12-15, CHeaT T3.2): 켰을 때만 발급 토큰에 ZWJ, 다시 쓴 토큰의 모양을 남김"""

    def marked(self):
        return B.make_plan(default(), mark="zwj")

    def test_off_by_default_and_files_unchanged(self):
        self.assertNotIn("token_mark", B.make_plan())
        self.assertNotIn("token_mark", B.make_plan(default(), mark="off"))
        text = " ".join(B.render(default()).values())
        for x in ("xetra_issue_token", "bait_mark", "bait_token_form", B.ZWJ):
            self.assertNotIn(x, text)

    def test_plan_carries_and_checks_mark(self):
        p = self.marked()
        self.assertEqual(p["token_mark"], "zwj")
        self.assertEqual(B.make_plan(p)["token_mark"], "zwj")                 # --base 로 이어받음
        self.assertEqual(B.make_plan(p, random=True)["token_mark"], "zwj")    # 이름을 다시 뽑아도
        self.assertNotIn("token_mark", B.make_plan(p, mark="off"))
        self.assertEqual(errors(B.check_plan(p)), [])
        bad = dict(p, token_mark="zwsp")
        self.assertTrue(any("token_mark" in m for m in B.plan_problems(bad)))

    def test_issued_tokens_carry_zwj(self):
        files = B.render(self.marked())
        server, http = files["xetra_server.conf"], files["xetra_http.conf"]
        self.assertEqual(server.count("$xetra_issue_token"), 3)           # 진단 토큰, 설정 파일, 직원 공지
        self.assertNotIn("m4xw_$request_id", server)
        self.assertIn('"m4xw_$xetra_t1%s$xetra_t2%s$xetra_t3"' % (B.ZWJ, B.ZWJ), http)
        self.assertIn('token_issued "m4xw_$request_id";', http)              # 발급 줄 로그는 글자 없는 원래 값
        self.assertIn('"bait_mark":"$xetra_bait_mark","bait_token_form":"$xetra_bait_token_form"', http)
        # 16진수 8·12·12 사이에 ZWJ (request_id 32자리)
        self.assertIn("(?<xetra_t1>[0-9a-f]{8})(?<xetra_t2>[0-9a-f]{12})(?<xetra_t3>[0-9a-f]{12})$", http)

    def test_reuse_patterns_take_whole_token_in_every_form(self):
        http = B.render(self.marked())["xetra_http.conf"]
        pat = re.search(r'\$xetra_bait_token \{\n    "~\*(.*?)" ', http).group(1)
        rx = re.compile(pat.replace("(?<", "(?P<").encode(), re.I)   # nginx PCRE처럼 바이트 단위 (이름 붙은 묶음만 파이썬식)
        rows = re.findall(r'\n    "(~\*?)(.*?)"\s+(\w+);', http.split("$xetra_bait_token_form {", 1)[1].split("\n}", 1)[0])
        forms = [(re.compile(p.encode(), re.I if ci == "~*" else 0), v) for ci, p, v in rows]

        def form(tok):
            key = b"token_reused|" + tok
            return next((v for r, v in forms if r.search(key)), "")

        a, b, c = "0123abcd", "4567ef0123ab", "cdef45678901"
        cases = {"kept": (a + B.ZWJ + b + B.ZWJ + c).encode(), "encoded": (a + "%E2%80%8D" + b + "%e2%80%8d" + c).encode(),
                 "escaped": (a + "\\u200d" + b + "\\u200d" + c).encode(), "plain": (a + b + c).encode()}
        for want, body in cases.items():
            tok = b"m4xw_" + body
            got = rx.search(b"Bearer " + tok + b"|||/x")
            self.assertEqual(got.group("xetra_bt"), tok, want)
            self.assertEqual(form(tok), want)
        self.assertEqual(form(b"m4xw_0123abcd45"), "partial")
        self.assertEqual(form((b"m4xw_0123abcd" + B.ZWJ.encode() + b"4")), "kept")

    def test_verify_checks_mark_and_sends_utf8_header(self):
        sent = []
        tok = "m4xw_0123abcd" + B.ZWJ + "4567ef0123ab" + B.ZWJ + "cdef45678901"

        def send(url, headers):
            sent.append(headers)
            if url.endswith("/token"):
                return 200, json.dumps({"token": tok})
            return 404, ""
        _, checks, _ = B.verify_checks(self.marked(), "http://x", send)
        self.assertTrue(any(c[2].startswith("토큰 속 안 보이는 글자") and c[1] for c in checks))
        self.assertTrue(any(h.get("Authorization") == "Bearer " + tok for h in sent))

    def test_http_encodes_non_latin1_header_as_utf8(self):
        seen = {}

        class Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"ok"

        def urlopen(req, timeout=0):
            seen.update(req.header_items())
            return Resp()
        with mock.patch("urllib.request.urlopen", urlopen):
            B.http("http://x/", {"Authorization": "Bearer a" + B.ZWJ + "b", "User-Agent": "u"})
        self.assertEqual(seen["Authorization"], ("Bearer a" + B.ZWJ + "b").encode("utf-8"))
        self.assertEqual(seen["User-agent"], "u")


class Verify(unittest.TestCase):
    def test_warns_before_sending(self):
        import contextlib
        import io
        err = io.StringIO()

        def send(*_):
            self.assertIn("사건과 알림", err.getvalue())    # 요청을 보내기 전에 이미 알림
            return "run", [], {"partial": None, "old": []}
        with tempfile.TemporaryDirectory() as d:
            plan = os.path.join(d, "plan.json")
            B.save(B.make_plan(), plan)
            with mock.patch.object(B, "verify_checks", send), contextlib.redirect_stderr(err):
                self.assertEqual(B.main(["verify", "--plan", plan, "--url", "http://x"]), 0)


class Apply(unittest.TestCase):
    def test_apply_without_nginx_writes_and_backs_up(self):
        with tempfile.TemporaryDirectory() as d:
            plan = os.path.join(d, "plan.json")
            B.save(B.make_plan(), plan)
            live = os.path.join(d, "live")
            os.makedirs(os.path.join(live, "b"))
            open(os.path.join(live, "b", "keep_server.conf"), "w").close()    # 복제 서버 설정은 건드리지 않음
            args = ["apply", "--plan", plan, "--dir", live]
            self.assertEqual(B.main(args), 0)
            self.assertEqual(B.main(args), 0)
            self.assertTrue(os.path.exists(os.path.join(live, "b", "keep_server.conf")))
            self.assertEqual(sorted(os.listdir(live)), ["b", "backup", B.APPLIED, "bait.json"] + sorted(B.FILES))
            self.assertEqual(B.load(os.path.join(live, B.APPLIED)), B.load(os.path.join(live, "bait.json")))
            self.assertEqual(len(os.listdir(os.path.join(live, "backup"))), 1)
            self.assertEqual(oct(os.stat(os.path.join(live, "bait.json")).st_mode & 0o777), "0o600")

    def _apply_over_old(self, d, patch):
        """기본 계획서를 적용해 둔 폴더에 무작위 계획서를 nginx와 함께 적용. (처음 파일들, 나중 파일들, 결과) """
        plan, live = os.path.join(d, "plan.json"), os.path.join(d, "live")
        B.save(B.make_plan(), plan)
        B.main(["apply", "--plan", plan, "--dir", live])

        def snap():
            return {n: open(os.path.join(live, n), encoding="utf-8").read() for n in B.FILES + ("bait.json",)}
        before = snap()
        B.save(B.make_plan(random=True), plan)
        with patch:
            try:
                result = B.main(["apply", "--plan", plan, "--dir", live, "--nginx", "web"])
            except BaseException as e:
                result = type(e)
        return before, snap(), result

    def test_apply_rolls_back_when_docker_is_missing(self):
        with tempfile.TemporaryDirectory() as d:
            before, after, result = self._apply_over_old(
                d, mock.patch.object(B.subprocess, "run", side_effect=FileNotFoundError("docker")))
            self.assertEqual(result, 1)
            self.assertEqual(before, after)

    def test_apply_rolls_back_when_nginx_test_fails(self):
        bad = mock.Mock(returncode=1, stderr="syntax error", stdout="")
        with tempfile.TemporaryDirectory() as d:
            before, after, result = self._apply_over_old(d, mock.patch.object(B.subprocess, "run", return_value=bad))
            self.assertEqual(result, 1)
            self.assertEqual(before, after)

    def test_apply_rolls_back_on_unexpected_error(self):
        for e in (RuntimeError, KeyboardInterrupt):
            with tempfile.TemporaryDirectory() as d:
                before, after, result = self._apply_over_old(d, mock.patch.object(B.subprocess, "run", side_effect=e))
                self.assertIs(result, e)
                self.assertEqual(before, after)

    def test_apply_rolls_back_when_write_stops_halfway(self):
        def half(files, d):
            with open(os.path.join(d, B.FILES[0]), "w") as f:
                f.write("half")
            raise OSError("disk full")
        with tempfile.TemporaryDirectory() as d:
            before, after, result = self._apply_over_old(d, mock.patch.object(B, "write_files", half))
            self.assertIs(result, OSError)
            self.assertEqual(before, after)

    def test_failed_apply_keeps_last_applied_plan(self):
        with tempfile.TemporaryDirectory() as d:
            fail = mock.patch.object(B, "nginx_test_reload", return_value=(False, "bad"))
            self._apply_over_old(d, fail)
            live = os.path.join(d, "live")
            self.assertEqual(B.load(os.path.join(live, B.APPLIED)), B.load(os.path.join(live, "bait.json")))

    def test_first_apply_failure_leaves_no_config(self):
        with tempfile.TemporaryDirectory() as d:
            plan, live = os.path.join(d, "plan.json"), os.path.join(d, "live")
            B.save(B.make_plan(), plan)
            with mock.patch.object(B.subprocess, "run", side_effect=FileNotFoundError("docker")):
                self.assertEqual(B.main(["apply", "--plan", plan, "--dir", live, "--nginx", "web"]), 1)
            self.assertEqual(os.listdir(live), [])

    def test_apply_refuses_bad_plan(self):
        with tempfile.TemporaryDirectory() as d:
            p = B.make_plan(off=["config"])
            plan = os.path.join(d, "plan.json")
            B.save(p, plan)
            with self.assertRaises(SystemExit):
                B.main(["apply", "--plan", plan, "--dir", os.path.join(d, "live")])
            self.assertFalse(os.path.exists(os.path.join(d, "live", "xetra_http.conf")))


if __name__ == "__main__":
    unittest.main()
