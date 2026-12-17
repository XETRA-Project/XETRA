// Users 화면 (docs/DASHBOARD.md 5-4절): 사용자 표. 관리자는 일반 사용자 추가·수정·삭제와 권한 셋 켜고 끄기
// 권한은 일반 사용자 한 명마다 따로 켬. 관리자 계정은 서버 명령(users_cli.py)으로만 다룸
// 사용자 목록 보기 권한만 있으면 표만 보임. 표시 이름 등 사용자 값은 JSX 텍스트로만 출력
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode, type RefObject } from "react";
import { ApiError, createUser, deleteUser, listUsers, updateUser } from "../api";
import { useAuth } from "../auth";
import { ago } from "../dashboard/parts";
import { Icon } from "../icons";
import { fmtTime, PERM_NAME, PERMS, ROLE_NAME } from "../labels";
import type { Perm, User, UserChange, UserSaved } from "../types";
import "../dashboard/dashboard.css";
import "./users.css";

type Perms = Record<Perm, boolean>;
const NO_PERMS: Perms = { can_view_users: false, can_edit_decoys: false, can_edit_incidents: false };
const PERM_SHORT: Record<Perm, string> = { can_edit_incidents: "사건 상태·메모", can_edit_decoys: "디코이 설정", can_view_users: "사용자 목록" };
const PERM_DESC: Record<Perm, string> = {
  can_edit_incidents: "사건 페이지에서 대응 상태와 메모를 저장",
  can_edit_decoys: "디코이 설정 탭에서 켜고 끄기·이름 다시 뽑기",
  can_view_users: "이 화면의 사용자 목록 보기 (추가·수정·삭제는 관리자만)",
};
const USERNAME = /^[a-z0-9][a-z0-9._-]{2,31}$/;   // api/auth.py USERNAME 과 같음
const USERNAME_RULE = "영어 소문자·숫자·.·_·- 로 3~32자, 영어나 숫자로 시작. 만든 뒤에는 바꿀 수 없습니다";
const NAME_MAX = 40;

const permsOf = (u: User): Perms => ({ can_view_users: u.can_view_users, can_edit_decoys: u.can_edit_decoys, can_edit_incidents: u.can_edit_incidents });
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

type Notice = { ok: boolean; text: string } | null;
type Temp = { username: string; password: string; why: "new" | "reset" } | null;

export default function Users() {
  const { user: me } = useAuth();
  const isAdmin = me.role === "admin";
  if (!isAdmin && !me.can_view_users) {
    return (
      <div className="dash users">
        <div className="page-head"><h1>사용자</h1></div>
        <section className="u-note" aria-labelledby="noperm-title">
          <Icon name="lock" size={18} />
          <div>
            <h2 id="noperm-title">사용자 목록을 볼 권한이 없습니다</h2>
            <p>필요하면 관리자에게 "사용자 목록 보기" 권한을 요청하세요.</p>
          </div>
        </section>
      </div>
    );
  }
  return <UserTable me={me} isAdmin={isAdmin} />;
}

function UserTable({ me, isAdmin }: { me: User; isAdmin: boolean }) {
  const [items, setItems] = useState<User[] | null>(null);
  const [error, setError] = useState("");
  const [now, setNow] = useState(() => new Date().toISOString());
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<number | null>(null);
  const [temp, setTemp] = useState<Temp>(null);
  const [notice, setNotice] = useState<Notice>(null);
  const [fresh, setFresh] = useState<number | null>(null);   // 방금 만들거나 바꾼 줄 (잠깐 강조)
  const [confirm, setConfirm] = useState<{ kind: "delete" | "reset"; u: User } | null>(null);
  const addBtn = useRef<HTMLButtonElement>(null);

  const load = useCallback(() => listUsers()
    .then((r) => { setItems(r.items); setError(""); setNow(new Date().toISOString()); })
    .catch((e) => setError(msg(e))), []);
  useEffect(() => { load(); }, [load]);

  // 만들기·초기화는 임시 비밀번호 안내를, 저장은 한 줄 알림을 띄움
  const done = (saved: UserSaved, why: "new" | "reset" | "saved") => {
    setFresh(saved.user.id);
    if (why !== "saved" && saved.temp_password) { setNotice(null); setTemp({ username: saved.user.username, password: saved.temp_password, why }); }
    else { setTemp(null); setNotice({ ok: true, text: `${saved.user.username} 계정을 저장했습니다.` }); }
    return load();
  };

  const runConfirm = (): Promise<void> => {
    if (!confirm) return Promise.resolve();
    const { kind, u } = confirm;
    setNotice(null);
    setTemp(null);
    const p = kind === "delete"
      ? deleteUser(u.id).then(() => { if (editing === u.id) setEditing(null); setNotice({ ok: true, text: `${u.username} 계정을 삭제했습니다.` }); return load(); })
      : updateUser(u.id, { reset_password: true }).then((saved) => done(saved, "reset"));
    return p.catch((e) => setNotice({ ok: false, text: msg(e) }));
  };

  const admins = items?.filter((u) => u.role === "admin").length ?? 0;
  const cols = 7 + (isAdmin ? 1 : 0);

  return (
    <div className="dash users">
      <div className="page-head">
        <h1>사용자</h1>
        <span className="spacer" />
        {isAdmin && !adding && (
          <button ref={addBtn} type="button" className="btn btn--primary" onClick={() => { setAdding(true); setNotice(null); }}>
            <Icon name="plus" size={18} />사용자 추가
          </button>
        )}
      </div>

      {!isAdmin && <p className="u-line"><Icon name="lock" size={16} />보기만 할 수 있습니다. 추가·수정·삭제와 권한 바꾸기는 관리자만 합니다.</p>}
      {temp && <TempPassword temp={temp} onClose={() => setTemp(null)} />}
      {notice && <p className={`u-msg${notice.ok ? "" : " bad"}`} role={notice.ok ? "status" : "alert"}><Icon name={notice.ok ? "check" : "alert"} size={18} />{notice.text}</p>}
      {adding && (
        <AddForm
          onCancel={() => { setAdding(false); requestAnimationFrame(() => addBtn.current?.focus()); }}
          onDone={(saved) => { setAdding(false); return done(saved, "new"); }}
        />
      )}

      <section className="card" aria-labelledby="ulist-title">
        <header>
          <h2 id="ulist-title">계정 {items ? `${items.length}개` : ""}</h2>
          {items && <span className="muted">관리자 {admins} · 일반 사용자 {items.length - admins} · 권한은 일반 사용자마다 따로 켬</span>}
        </header>
        {error ? <p className="banner u-banner"><Icon name="alert" size={18} />불러오지 못했습니다: {error}</p>
          : !items ? <div className="skeleton u-skel" aria-label="불러오는 중" />
          : (
            <div className="u-wrap">
              <table className="utable">
                <thead>
                  <tr>
                    <th scope="col">사용자</th>
                    <th scope="col">역할</th>
                    {PERMS.map((p) => <th key={p} scope="col">{PERM_SHORT[p]}</th>)}
                    <th scope="col">상태</th>
                    <th scope="col">마지막 로그인</th>
                    {isAdmin && <th scope="col"><span className="sr-only">관리</span></th>}
                  </tr>
                </thead>
                <tbody>
                  {items.map((u) => (
                    <Row key={u.id} u={u} me={me} now={now} isAdmin={isAdmin} cols={cols} fresh={fresh === u.id}
                      editing={editing === u.id}
                      onEdit={() => { setEditing(editing === u.id ? null : u.id); setNotice(null); }}
                      onDelete={() => setConfirm({ kind: "delete", u })}>
                      {editing === u.id && (
                        <EditForm u={u}
                          onCancel={() => setEditing(null)}
                          onSaved={(saved) => { setEditing(null); return done(saved, "saved"); }}
                          onReset={() => setConfirm({ kind: "reset", u })} />
                      )}
                    </Row>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </section>

      {confirm && (
        <Confirm
          title={confirm.kind === "delete" ? `${confirm.u.username} 계정을 삭제할까요?` : `${confirm.u.username}의 비밀번호를 초기화할까요?`}
          action={confirm.kind === "delete" ? "삭제" : "초기화"}
          danger={confirm.kind === "delete"}
          onYes={runConfirm}
          onClose={() => setConfirm(null)}>
          {confirm.kind === "delete" ? (
            <p><b>{confirm.u.display_name}</b> ({confirm.u.username}) 계정과 그 계정의 로그인이 지워집니다. 되돌릴 수 없습니다. 디코이 바꾼 기록에 남은 아이디는 그대로입니다.</p>
          ) : (
            <p><b>{confirm.u.display_name}</b> ({confirm.u.username}) 님의 지금 로그인이 끊기고, 새 임시 비밀번호를 한 번만 보여 줍니다. 그 사용자는 다음 로그인에서 새 비밀번호를 정해야 합니다.</p>
          )}
        </Confirm>
      )}
    </div>
  );
}

function Row({ u, me, now, isAdmin, cols, fresh, editing, onEdit, onDelete, children }: {
  u: User; me: User; now: string; isAdmin: boolean; cols: number; fresh: boolean; editing: boolean;
  onEdit: () => void; onDelete: () => void; children: ReactNode;
}) {
  const admin = u.role === "admin";
  const editId = `edit-${u.id}`;
  return (
    <>
      <tr className={`${fresh ? "is-fresh" : ""}${editing ? " is-open" : ""}${u.disabled ? " is-off" : ""}`.trim() || undefined}>
        <th scope="row" className="u-name">
          <span className="u-id">
            <span className="u-who"><b>{u.display_name}</b>{u.id === me.id && <span className="me">나</span>}</span>
            <span className="mono">{u.username}</span>
          </span>
        </th>
        <td data-label="역할"><span className={`role${admin ? " admin" : ""}`}>{ROLE_NAME[u.role]}</span></td>
        {PERMS.map((p) => (
          <td key={p} data-label={PERM_SHORT[p]}>
            {admin ? <span className="perm on"><Icon name="tick" size={14} />항상</span>
              : u[p] ? <span className="perm on"><Icon name="tick" size={14} />켬</span>
              : <span className="perm"><Icon name="x" size={14} />끔</span>}
          </td>
        ))}
        <td data-label="상태"><StateChip u={u} /></td>
        <td data-label="마지막 로그인"><span title={u.last_login_at ? fmtTime(u.last_login_at) : undefined}>{u.last_login_at ? ago(u.last_login_at, now) : "없음"}</span></td>
        {isAdmin && (
          <td className="u-act">
            {admin ? <span className="muted">서버 명령으로 관리</span> : (
              <>
                <button type="button" className="btn btn--sm" aria-expanded={editing} aria-controls={editing ? editId : undefined} onClick={onEdit}>
                  <Icon name={editing ? "chevronUp" : "pencil"} size={16} />{editing ? "닫기" : "수정"}<span className="sr-only"> {u.username}</span>
                </button>
                <button type="button" className="btn btn--sm btn--danger-ghost" onClick={onDelete}>
                  <Icon name="trash" size={16} />삭제<span className="sr-only"> {u.username}</span>
                </button>
              </>
            )}
          </td>
        )}
      </tr>
      {children && <tr className="edit-row" id={editId}><td colSpan={cols}>{children}</td></tr>}
    </>
  );
}

function StateChip({ u }: { u: User }) {
  if (u.disabled) return <span className="ustate off"><Icon name="x" size={14} />사용 중지</span>;
  if (u.locked) return <span className="ustate warn"><Icon name="lock" size={14} />잠김 (5번 틀림)</span>;
  if (u.must_change_password) return <span className="ustate warn"><Icon name="key" size={14} />임시 비밀번호</span>;
  return <span className="ustate ok"><Icon name="check" size={14} />사용 중</span>;
}

// 만들거나 초기화한 임시 비밀번호: 한 번만 보여 줌 (서버에는 해시만 남음)
function TempPassword({ temp, onClose }: { temp: NonNullable<Temp>; onClose: () => void }) {
  const box = useRef<HTMLElement>(null);
  const code = useRef<HTMLElement>(null);
  const [copied, setCopied] = useState<"" | "ok" | "select">("");
  useEffect(() => { setCopied(""); box.current?.focus(); }, [temp]);
  const selectCode = () => {
    const r = document.createRange();
    if (!code.current) return;
    r.selectNodeContents(code.current);
    getSelection()?.removeAllRanges();
    getSelection()?.addRange(r);
    setCopied("select");
  };
  // 클립보드는 https·localhost 에서만 됨. 안 되면 글자를 골라 두고 Ctrl+C 를 안내
  const copy = () => {
    if (!navigator.clipboard) { selectCode(); return; }
    navigator.clipboard.writeText(temp.password).then(() => setCopied("ok"), selectCode);
  };
  return (
    <section ref={box} tabIndex={-1} className="temp" aria-labelledby="temp-title" aria-describedby="temp-desc">
      <Icon name="key" size={20} />
      <div className="temp-body">
        <h2 id="temp-title">{temp.why === "new" ? `${temp.username} 계정을 만들었습니다` : `${temp.username}의 비밀번호를 초기화했습니다`}</h2>
        <p id="temp-desc">임시 비밀번호를 본인에게 직접 전달하세요. 이 안내를 닫거나 화면을 옮기면 다시 볼 수 없습니다(잃으면 비밀번호 초기화). 처음 로그인할 때 새 비밀번호를 정하게 됩니다.</p>
        <div className="temp-pw">
          <code ref={code} aria-label="임시 비밀번호">{temp.password}</code>
          <button type="button" className="btn" onClick={copy}><Icon name={copied === "ok" ? "tick" : "copy"} size={16} />{copied === "ok" ? "복사함" : "복사"}</button>
        </div>
        <p className="temp-live" aria-live="polite">{copied === "ok" ? "임시 비밀번호를 복사했습니다." : copied === "select" ? "이 브라우저에서는 바로 복사할 수 없어 글자를 골라 두었습니다. Ctrl+C(⌘C)로 복사하세요." : ""}</p>
      </div>
      <button type="button" className="btn temp-close" onClick={onClose}>닫기</button>
    </section>
  );
}

function TextField({ id, label, value, onChange, hint, error, inputRef, maxLength, autoComplete = "off" }: {
  id: string; label: string; value: string; onChange: (v: string) => void; hint?: string; error?: string;
  inputRef?: RefObject<HTMLInputElement>; maxLength?: number; autoComplete?: string;
}) {
  const describedBy = [hint && `${id}-hint`, error && `${id}-err`].filter(Boolean).join(" ") || undefined;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} ref={inputRef} type="text" value={value} onChange={(e) => onChange(e.target.value)} maxLength={maxLength}
        autoComplete={autoComplete} autoCapitalize="none" autoCorrect="off" spellCheck={false}
        aria-invalid={error ? true : undefined} aria-describedby={describedBy} />
      {hint && <p className="field-hint" id={`${id}-hint`}>{hint}</p>}
      {error && <p className="field-err" id={`${id}-err`}><Icon name="alert" size={14} />{error}</p>}
    </div>
  );
}

// 켜고 끄는 칸: 스위치 위치와 "켬/끔" 글자로 상태를 보임 (색만으로 알리지 않음)
function SwitchRow({ id, label, desc, checked, onChange }: { id: string; label: string; desc: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="sw-row">
      <button id={id} type="button" role="switch" className="switch" aria-checked={checked} aria-describedby={`${id}-d`} onClick={() => onChange(!checked)}>
        <span className="knob" />
      </button>
      <div className="sw-text">
        <span className="sw-top"><label htmlFor={id}>{label}</label><span className={`sw-state${checked ? " on" : ""}`} aria-hidden="true">{checked ? "켬" : "끔"}</span></span>
        <span className="sw-desc" id={`${id}-d`}>{desc}</span>
      </div>
    </div>
  );
}

function PermSwitches({ idPrefix, value, onChange }: { idPrefix: string; value: Perms; onChange: (v: Perms) => void }) {
  return (
    <fieldset className="perms">
      <legend>권한</legend>
      {PERMS.map((p) => (
        <SwitchRow key={p} id={`${idPrefix}-${p}`} label={PERM_NAME[p]} desc={PERM_DESC[p]} checked={value[p]} onChange={(v) => onChange({ ...value, [p]: v })} />
      ))}
    </fieldset>
  );
}

function AddForm({ onDone, onCancel }: { onDone: (s: UserSaved) => Promise<unknown>; onCancel: () => void }) {
  const [username, setUsername] = useState("");
  const [display, setDisplay] = useState("");
  const [perms, setPerms] = useState<Perms>(NO_PERMS);
  const [idErr, setIdErr] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const idRef = useRef<HTMLInputElement>(null);
  useEffect(() => { idRef.current?.focus(); }, []);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const name = username.trim().toLowerCase();
    setError("");
    if (!USERNAME.test(name)) { setIdErr(name ? "아이디 규칙에 맞지 않습니다" : "아이디를 입력해 주세요"); idRef.current?.focus(); return; }
    setIdErr("");
    setBusy(true);
    createUser({ username: name, display_name: display.trim(), ...perms })
      .then(onDone)
      .catch((err) => {
        setBusy(false);
        if (err instanceof ApiError && (err.status === 409 || err.status === 422)) { setIdErr(err.message); idRef.current?.focus(); }
        else setError(msg(err));
      });
  };

  return (
    <section className="card u-add" aria-labelledby="add-title">
      <header><h2 id="add-title">사용자 추가</h2><span className="muted">일반 사용자로 만들어집니다. 권한은 모두 꺼진 채로 시작</span></header>
      <form className="form u-form" onSubmit={submit} noValidate>
        <div className="u-cols">
          <div className="u-fields">
            <TextField id="add-id" label="아이디" value={username} onChange={setUsername} hint={USERNAME_RULE} error={idErr} inputRef={idRef} maxLength={32} />
            <TextField id="add-name" label="표시 이름 (선택)" value={display} onChange={setDisplay} hint={`비우면 아이디로 보입니다. ${NAME_MAX}자까지`} maxLength={NAME_MAX} />
          </div>
          <PermSwitches idPrefix="add" value={perms} onChange={setPerms} />
        </div>
        {error && <p className="u-msg bad" role="alert"><Icon name="alert" size={18} />{error}</p>}
        <div className="u-actions">
          <button type="submit" className="btn btn--primary" disabled={busy}>{busy ? "만드는 중…" : "만들고 임시 비밀번호 받기"}</button>
          <button type="button" className="btn" onClick={onCancel}>취소</button>
        </div>
      </form>
    </section>
  );
}

function EditForm({ u, onSaved, onCancel, onReset }: { u: User; onSaved: (s: UserSaved) => Promise<unknown>; onCancel: () => void; onReset: () => void }) {
  const [display, setDisplay] = useState(u.display_name);
  const [perms, setPerms] = useState<Perms>(() => permsOf(u));
  const [disabled, setDisabled] = useState(u.disabled);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const change: UserChange = {};
  if (display.trim() !== u.display_name) change.display_name = display.trim();
  for (const p of PERMS) if (perms[p] !== u[p]) change[p] = perms[p];
  if (disabled !== u.disabled) change.disabled = disabled;
  const dirty = Object.keys(change).length > 0;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (busy || !dirty) return;
    setBusy(true);
    setError("");
    updateUser(u.id, change).then(onSaved).catch((err) => { setBusy(false); setError(msg(err)); });
  };

  const id = `e${u.id}`;
  return (
    <form className="form u-form" onSubmit={submit} noValidate aria-label={`${u.username} 수정`}>
      <div className="u-cols">
        <div className="u-fields">
          <TextField id={`${id}-name`} label="표시 이름" value={display} onChange={setDisplay} hint={`비우면 아이디로 보입니다. ${NAME_MAX}자까지. 아이디는 바꿀 수 없습니다`} maxLength={NAME_MAX} />
          <SwitchRow id={`${id}-off`} label="사용 중지" desc="켜면 로그인할 수 없고, 지금 로그인도 끊깁니다. 계정과 기록은 남습니다" checked={disabled} onChange={setDisabled} />
        </div>
        <PermSwitches idPrefix={id} value={perms} onChange={setPerms} />
      </div>
      {error && <p className="u-msg bad" role="alert"><Icon name="alert" size={18} />{error}</p>}
      <div className="u-actions">
        <button type="submit" className="btn btn--primary" disabled={busy || !dirty}>{busy ? "저장하는 중…" : "저장"}</button>
        <button type="button" className="btn" onClick={onCancel}>취소</button>
        <span className="spacer" />
        <button type="button" className="btn" onClick={onReset}><Icon name="key" size={16} />비밀번호 초기화</button>
      </div>
      <p className="field-hint">권한은 저장하면 그 사용자의 다음 요청부터 바로 적용됩니다.</p>
    </form>
  );
}

// 확인 창: 첫 포커스는 "취소" (창을 열면 브라우저가 처음 단추에 포커스). Esc 로도 닫힘
function Confirm({ title, action, danger, onYes, onClose, children }: {
  title: string; action: string; danger: boolean; onYes: () => Promise<void>; onClose: () => void; children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { ref.current?.showModal(); }, []);
  const yes = () => {
    setBusy(true);
    onYes().finally(() => ref.current?.close());
  };
  return (
    <dialog ref={ref} className="confirm" aria-labelledby="cf-title" onClose={onClose} onCancel={(e) => { if (busy) e.preventDefault(); }}>
      <h2 id="cf-title">{title}</h2>
      {children}
      <div className="cf-actions">
        <button type="button" className="btn" disabled={busy} onClick={() => ref.current?.close()}>취소</button>
        <button type="button" className={`btn ${danger ? "btn--danger" : "btn--primary"}`} disabled={busy} onClick={yes}>
          {busy ? `${action}하는 중…` : action}
        </button>
      </div>
    </dialog>
  );
}
