// 로그인 (docs/DASHBOARD.md 5-4절): 로그인 창 → (임시 비밀번호면) 새 비밀번호 정하기 → 화면
// 로그인한 사용자와 권한은 useAuth() 로 꺼내 씀. 권한은 화면을 옮길 때마다 서버에서 다시 읽음 (관리자가 바꾸면 바로 반영)
import { createContext, useCallback, useContext, useEffect, useRef, useState, type FormEvent, type ReactNode, type RefObject } from "react";
import { ApiError, changePassword, getMe, getSetup, login, logout, whenSignedOut } from "./api";
import { Icon } from "./icons";
import Logo from "./Logo";
import { isMock } from "./mock";
import type { User } from "./types";
import "./auth.css";

interface Auth { user: User; setUser: (u: User) => void; signOut: () => void }
const AuthCtx = createContext<Auth | null>(null);

export function useAuth(): Auth {
  const a = useContext(AuthCtx);
  if (!a) throw new Error("useAuth 는 AuthGate 안에서만 씀");
  return a;
}

type State =
  | { kind: "loading" }
  | { kind: "error"; message: string }          // API 에 닿지 못함 (로그인 여부를 모름)
  | { kind: "signin"; notice?: string }
  | { kind: "in"; user: User };

const isSignedOut = (e: unknown) => (e as { status?: number })?.status === 401;
const ENDED = "로그인이 끝났습니다. 다시 로그인해 주세요.";

export function AuthGate({ children }: { children: ReactNode }) {
  const [st, setSt] = useState<State>({ kind: "loading" });
  const signIn = useCallback((user: User) => setSt({ kind: "in", user }), []);

  const check = useCallback(() => {
    setSt({ kind: "loading" });
    getMe().then(signIn).catch((e) => setSt(isSignedOut(e) ? { kind: "signin" } : { kind: "error", message: (e as Error).message }));
  }, [signIn]);
  useEffect(check, [check]);

  // 로그인한 채로 다른 요청이 401 이 되면 (12시간이 지남, 계정 사용 중지·삭제) 로그인 창으로
  useEffect(() => {
    whenSignedOut(() => setSt((s) => (s.kind === "in" ? { kind: "signin", notice: ENDED } : s)));
    return () => whenSignedOut(null);
  }, []);

  // 화면을 옮길 때마다 내 정보를 다시 읽어 메뉴·단추를 맞춤 (바뀌지 않았으면 그대로 둠)
  const signedIn = st.kind === "in";
  useEffect(() => {
    if (!signedIn) return;
    const f = () => getMe()
      .then((u) => setSt((s) => (s.kind === "in" && JSON.stringify(s.user) !== JSON.stringify(u) ? { kind: "in", user: u } : s)))
      .catch((e) => { if (isSignedOut(e)) setSt({ kind: "signin", notice: ENDED }); });
    addEventListener("hashchange", f);
    return () => removeEventListener("hashchange", f);
  }, [signedIn]);

  const signOut = useCallback(() => {
    logout().catch(() => { /* 서버에 닿지 않아도 화면은 로그인 창으로 */ })
      .finally(() => setSt({ kind: "signin", notice: "로그아웃했습니다." }));
  }, []);

  if (st.kind === "loading") return <main className="auth" id="main" aria-busy="true"><span className="sr-only">로그인 확인 중</span></main>;
  if (st.kind === "error") return <Unreachable message={st.message} retry={check} />;
  if (st.kind === "signin") return <SignIn notice={st.notice} onDone={signIn} />;
  if (st.user.must_change_password) return <FirstPassword user={st.user} onDone={signIn} onSignOut={signOut} />;
  return <AuthCtx.Provider value={{ user: st.user, setUser: signIn, signOut }}>{children}</AuthCtx.Provider>;
}

function useLoginTitle() {
  useEffect(() => { document.title = "Login · XETRA"; }, []);
}

function AuthScreen({ labelledBy, children }: { labelledBy: string; children: ReactNode }) {
  return (
    <main className="auth" id="main">
      <section className="auth-card" aria-labelledby={labelledBy}>
        <div className="auth-brand"><Logo size={30} /><span>XETRA</span></div>
        {children}
      </section>
    </main>
  );
}

function Unreachable({ message, retry }: { message: string; retry: () => void }) {
  useLoginTitle();
  return (
    <AuthScreen labelledBy="auth-title">
      <h1 id="auth-title">API에 연결할 수 없습니다</h1>
      <p className="auth-msg bad" role="alert"><Icon name="alert" size={18} />{message}</p>
      <p className="auth-lead">web(로컬 시연은 api) 컨테이너가 떠 있는지 확인한 뒤 다시 시도해 주세요.</p>
      <div className="form"><button type="button" className="btn btn--primary" onClick={retry}>다시 시도</button></div>
    </AuthScreen>
  );
}

function SignIn({ notice, onDone }: { notice?: string; onDone: (u: User) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [needsAdmin, setNeedsAdmin] = useState(false);
  const idRef = useRef<HTMLInputElement>(null);
  const pwRef = useRef<HTMLInputElement>(null);
  useLoginTitle();
  useEffect(() => { getSetup().then((s) => setNeedsAdmin(s.needs_admin)).catch(() => { /* 안내만 못 보여 줌 */ }); }, []);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (!username.trim() || !password) {
      setError("아이디와 비밀번호를 입력해 주세요");
      (username.trim() ? pwRef : idRef).current?.focus();
      return;
    }
    setBusy(true);
    setError("");
    login(username.trim(), password).then(onDone).catch((err: Error) => {
      // 아이디는 남기고 비밀번호만 비움
      setError(err.message);
      setPassword("");
      setBusy(false);
      pwRef.current?.focus();
    });
  };

  return (
    <AuthScreen labelledBy="auth-title">
      <h1 id="auth-title">로그인</h1>
      {error ? <p className="auth-msg bad" role="alert"><Icon name="alert" size={18} />{error}</p>
        : notice ? <p className="auth-msg" role="status"><Icon name="check" size={18} />{notice}</p> : null}
      <form className="form" onSubmit={submit} noValidate>
        <div className="field">
          <label htmlFor="login-id">아이디</label>
          <input id="login-id" ref={idRef} name="username" type="text" value={username} onChange={(e) => setUsername(e.target.value)}
            autoComplete="username" autoCapitalize="none" autoCorrect="off" spellCheck={false} autoFocus={!username} />
        </div>
        <PasswordField id="login-pw" label="비밀번호" value={password} onChange={setPassword} autoComplete="current-password" inputRef={pwRef} name="password" />
        <button type="submit" className="btn btn--primary btn--block" disabled={busy}>{busy ? "확인하는 중…" : "로그인"}</button>
      </form>
      {needsAdmin && (
        <div className="auth-setup" role="note">
          <b>관리자 계정이 아직 없습니다</b>
          <p>서버의 web(로컬 시연은 api) 컨테이너 안에서 아래 명령으로 만든 뒤 로그인하세요.</p>
          <code>python users_cli.py admin &lt;아이디&gt;</code>
        </div>
      )}
      {isMock && <p className="auth-foot">목업 모드: 서버 없이 아무 비밀번호로 들어갑니다. 아이디 kim, lee.ops, park은 그 사용자로 보입니다.</p>}
    </AuthScreen>
  );
}

// 관리자가 만든 계정·비밀번호를 초기화한 계정의 첫 로그인: 새 비밀번호를 정해야 화면으로 감 (그동안 API 도 403)
function FirstPassword({ user, onDone, onSignOut }: { user: User; onDone: (u: User) => void; onSignOut: () => void }) {
  useLoginTitle();
  return (
    <AuthScreen labelledBy="first-title">
      <h1 id="first-title">새 비밀번호 정하기</h1>
      <p className="auth-lead">
        <b>{user.display_name}</b> ({user.username}) 님은 임시 비밀번호로 로그인했습니다. 다른 기능을 쓰려면 먼저 새 비밀번호를 정해 주세요.
      </p>
      <PasswordForm user={user} idPrefix="first" submitLabel="새 비밀번호로 시작" currentLabel="임시 비밀번호" onDone={onDone} />
      <button type="button" className="auth-link" onClick={onSignOut}>로그아웃</button>
    </AuthScreen>
  );
}

// 비밀번호 칸: 보기 단추(눌린 상태로 알림), 붙여넣기·비밀번호 관리자 허용
export function PasswordField({ id, label, value, onChange, autoComplete, inputRef, hint, error, name }: {
  id: string; label: string; value: string; onChange: (v: string) => void; autoComplete: "current-password" | "new-password";
  inputRef?: RefObject<HTMLInputElement>; hint?: string; error?: string; name?: string;
}) {
  const [show, setShow] = useState(false);
  const describedBy = [hint && `${id}-hint`, error && `${id}-err`].filter(Boolean).join(" ") || undefined;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="pw">
        <input id={id} ref={inputRef} name={name} type={show ? "text" : "password"} value={value} onChange={(e) => onChange(e.target.value)}
          autoComplete={autoComplete} autoCapitalize="none" autoCorrect="off" spellCheck={false}
          aria-invalid={error ? true : undefined} aria-describedby={describedBy} />
        <button type="button" className="pw-eye" aria-label="비밀번호 보기" aria-pressed={show} aria-controls={id} onClick={() => setShow((s) => !s)}>
          <Icon name={show ? "eyeOff" : "eye"} size={18} />
        </button>
      </div>
      {hint && <p className="field-hint" id={`${id}-hint`}>{hint}</p>}
      {error && <p className="field-err" id={`${id}-err`}><Icon name="alert" size={14} />{error}</p>}
    </div>
  );
}

type PwErrors = Partial<Record<"cur" | "next" | "again", string>>;

// 비밀번호 바꾸기: 첫 로그인 화면과 설정의 "내 계정"이 같이 씀. 규칙은 api/auth.py password_problem 과 같음
export function PasswordForm({ user, idPrefix, submitLabel, currentLabel = "지금 비밀번호", onDone }: {
  user: User; idPrefix: string; submitLabel: string; currentLabel?: string; onDone: (u: User) => void;
}) {
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [errs, setErrs] = useState<PwErrors>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const refs = { cur: useRef<HTMLInputElement>(null), next: useRef<HTMLInputElement>(null), again: useRef<HTMLInputElement>(null) };

  const show = (er: PwErrors) => {
    setErrs(er);
    const first = (["cur", "next", "again"] as const).find((k) => er[k]);
    if (first) refs[first].current?.focus();
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const er: PwErrors = {};
    if (!cur) er.cur = `${currentLabel}를 입력해 주세요`;
    if (next.length < 10) er.next = "10자 이상으로 정해 주세요";
    else if (next.length > 128) er.next = "128자까지입니다";
    else if (next.trim().toLowerCase() === user.username.toLowerCase()) er.next = "아이디와 같은 비밀번호는 쓸 수 없습니다";
    else if (next === cur) er.next = "지금과 다른 비밀번호를 정해 주세요";
    if (!er.next && again !== next) er.again = "새 비밀번호와 같지 않습니다";
    setError("");
    if (Object.keys(er).length) { show(er); return; }
    setErrs({});
    setBusy(true);
    changePassword(cur, next).then((u) => {
      setCur(""); setNext(""); setAgain("");
      setBusy(false);
      onDone(u);
    }).catch((err: Error) => {
      setBusy(false);
      if (err instanceof ApiError && err.status === 400) show({ cur: err.message });      // 지금 비밀번호가 틀림
      else if (err instanceof ApiError && err.status === 422) show({ next: err.message }); // 새 비밀번호 규칙
      else setError(err.message);
    });
  };

  return (
    <form className="form" onSubmit={submit} noValidate>
      {error && <p className="auth-msg bad" role="alert"><Icon name="alert" size={18} />{error}</p>}
      {/* 비밀번호 관리자가 어느 계정의 비밀번호인지 알게 아이디를 숨겨 둠 */}
      <input type="text" name="username" autoComplete="username" value={user.username} readOnly hidden />
      <PasswordField id={`${idPrefix}-cur`} label={currentLabel} value={cur} onChange={setCur} autoComplete="current-password" inputRef={refs.cur} error={errs.cur} />
      <PasswordField id={`${idPrefix}-new`} label="새 비밀번호" value={next} onChange={setNext} autoComplete="new-password" inputRef={refs.next}
        hint="10~128자, 아이디와 다르게. 붙여넣기와 비밀번호 관리자를 쓸 수 있습니다." error={errs.next} />
      <PasswordField id={`${idPrefix}-again`} label="새 비밀번호 확인" value={again} onChange={setAgain} autoComplete="new-password" inputRef={refs.again} error={errs.again} />
      <button type="submit" className="btn btn--primary" disabled={busy}>{busy ? "바꾸는 중…" : submitLabel}</button>
    </form>
  );
}
