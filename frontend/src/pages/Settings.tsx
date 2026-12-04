// 설정. 지금은 시연용 목업 모드만 (화면 밝기는 왼쪽 메뉴 아래에서 바꿈)
import { Icon } from "../icons";
import { isMock } from "../mock";

export default function Settings() {
  return (
    <>
      <div className="page-head"><h1>설정</h1></div>
      <section className="mode-box" aria-labelledby="mock-title">
        <h2 id="mock-title">시연용 목업 모드</h2>
        <p>
          서버의 실제 탐지 결과 대신, 화면에 들어 있는 시연용 가짜 데이터로 상황판과 사건 화면을 보여줍니다.
          켜져 있는 동안 모든 화면 위에 "목업 데이터" 표시가 나오고, 상태를 바꿔도 서버에는 저장되지 않습니다.
          주소 끝에 <code>?mock</code>을 붙여도 켜집니다.
        </p>
        {isMock
          ? <a href={location.pathname + "#/"}>목업 모드 끄기 (실제 데이터로)<Icon name="arrowRight" size={16} /></a>
          : <a href={location.pathname + "?mock#/"}>목업 모드로 상황판 보기<Icon name="arrowRight" size={16} /></a>}
      </section>
    </>
  );
}
