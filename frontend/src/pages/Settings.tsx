// 설정: 내 계정(비밀번호 바꾸기)과 시연용 목업 모드 (화면 밝기는 왼쪽 메뉴 아래에서 바꿈)
import { useState } from "react";
import { PasswordForm, useAuth } from "../auth";
import { Icon } from "../icons";
import { PERM_NAME, PERMS, ROLE_NAME } from "../labels";
import { isMock } from "../mock";

function Account() {
  const { user, setUser } = useAuth();
  const [done, setDone] = useState(false);
  return (
    <section className="account" aria-labelledby="account-title">
      <h2 id="account-title">내 계정</h2>
      <div className="who-card">
        <span className="av" aria-hidden="true"><Icon name="user" size={20} /></span>
        <span className="who-name"><b>{user.display_name}</b><span>{ROLE_NAME[user.role]} · 아이디 {user.username}</span></span>
      </div>
      <div>
        <h3>권한</h3>
        <ul className="perm-list" aria-label="내 권한">
          {PERMS.map((p) => (
            <li key={p} className={user[p] ? "on" : undefined}>
              <Icon name={user[p] ? "tick" : "x"} size={14} />{PERM_NAME[p]}<span className="sr-only">{user[p] ? " 있음" : " 없음"}</span>
            </li>
          ))}
        </ul>
      </div>
      <div className="pw-part">
        <h3>비밀번호 바꾸기</h3>
        <p>바꾸면 이 브라우저는 로그인된 채로 두고, 다른 곳의 로그인은 모두 끊습니다.</p>
        {done && <p className="auth-msg" role="status"><Icon name="check" size={18} />비밀번호를 바꿨습니다.</p>}
        <PasswordForm user={user} idPrefix="acct" submitLabel="비밀번호 바꾸기" onDone={(u) => { setUser(u); setDone(true); }} />
      </div>
    </section>
  );
}

export default function Settings() {
  return (
    <>
      <div className="page-head"><h1>설정</h1></div>
      <Account />
      <section className="mode-box" aria-labelledby="mock-title">
        <h2 id="mock-title">시연용 목업 모드</h2>
        <p>
          서버의 실제 탐지 결과 대신, 화면에 들어 있는 시연용 가짜 데이터로 대시보드와 사건 화면을 보여줍니다.
          켜져 있는 동안 모든 화면 위에 "목업 데이터" 표시가 나오고, 상태를 바꿔도 서버에는 저장되지 않습니다.
          주소 끝에 <code>?mock</code>을 붙여도 켜집니다.
        </p>
        {isMock
          ? <a href={location.pathname + "#/"}>목업 모드 끄기 (실제 데이터로)<Icon name="arrowRight" size={16} /></a>
          : <a href={location.pathname + "?mock#/"}>목업 모드로 대시보드 보기<Icon name="arrowRight" size={16} /></a>}
      </section>
    </>
  );
}
