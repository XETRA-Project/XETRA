// 아직 만들지 않은 화면
export default function Placeholder({ title, note }: { title: string; note: string }) {
  return (
    <>
      <div className="page-head"><h1>{title}</h1></div>
      <div className="empty-card"><b>준비 중입니다</b>{note}</div>
    </>
  );
}
