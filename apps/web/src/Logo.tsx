import { useId } from "react";

// XETRA 로고: 로봇 5. 육각 머리 (2026-12-04 확정, design-examples/logo-robot-trap.html 의 r5)
// 머리와 눈 막대는 currentColor, 이마의 낚시바늘은 --accent. 한 가지 색으로 쓰려면 --accent 를 currentColor 로
export default function Logo({ size = 28, title }: { size?: number; title?: string }) {
  const cut = useId();   // 한 화면에 여러 개 그려도 mask id 가 겹치지 않게
  return (
    <svg className="logo" width={size} height={size} viewBox="0 0 64 64" role={title ? "img" : undefined}
      aria-hidden={title ? undefined : true} aria-label={title} focusable="false">
      <mask id={cut} maskUnits="userSpaceOnUse" x="0" y="0" width="64" height="64">
        <rect width="64" height="64" fill="#fff" />
        <circle cx="25" cy="41" r="2.6" fill="#000" />
        <circle cx="39" cy="41" r="2.6" fill="#000" />
      </mask>
      <path d="M19 9h26l13 23.5L45 56H19L6 32.5z" fill="none" stroke="currentColor" strokeWidth="5" strokeLinejoin="round" />
      <rect x="17" y="35.5" width="30" height="11" rx="5.5" fill="currentColor" mask={`url(#${cut})`} />
      <path d="M36 15.5V23.5a5 5 0 0 1-10 0v-3l3.4 2.8" fill="none" stroke="var(--accent, currentColor)" strokeWidth="3.8"
        strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
