// 几何构图来自 agy 的 login-prototype.html；不表达任何网络实时状态。
export function LoginArt() {
  return <section className="sy-login-art" aria-hidden="true">
    <div className="sy-login-art__brand"><span className="sy-brandmark" /><span>Switchyard</span></div>
    <svg className="sy-login-art__svg" viewBox="0 0 840 900" preserveAspectRatio="xMidYMid slice">

        <rect x="92" y="214" width="270" height="178" rx="22" fill="rgba(255,255,255,0.46)" stroke="rgba(255,255,255,0.88)" />
        <rect x="292" y="336" width="388" height="236" rx="26" fill="rgba(255,255,255,0.58)" stroke="rgba(255,255,255,0.92)" />
        <rect x="466" y="164" width="256" height="164" rx="20" fill="rgba(255,255,255,0.40)" stroke="rgba(255,255,255,0.84)" />


        <path className="sy-track-base" d="M -40 280 H 210 C 295 280 335 220 420 220 H 880" />
        <path className="sy-track-base" d="M -40 350 H 300 C 370 350 400 295 470 295 H 880" />
        <path className="sy-track-base" d="M -40 430 H 880" />
        <path className="sy-track-base" d="M -40 550 H 290 C 380 550 430 640 520 640 H 880" />
        <path className="sy-track-base" d="M 190 550 C 275 550 320 715 430 715 H 880" />


        <path className="sy-track-soft" d="M -40 280 H 210 C 290 280 330 430 430 430" />
        <path className="sy-track-cyan" d="M 190 550 C 280 550 315 295 470 295 H 880" />
        <path className="sy-track-hero" d="M -40 550 H 190 C 310 550 310 430 430 430 H 880" />


        <path className="sy-track-pulse-iris" d="M -40 550 H 190 C 310 550 310 430 430 430 H 880" />
        <path className="sy-track-pulse-cyan" d="M 190 550 C 280 550 315 295 470 295 H 880" />


        <rect x="612" y="420" width="56" height="20" rx="10" fill="#FFFFFF" stroke="#D9D6FE" strokeWidth="1.5" />
        <circle cx="626" cy="430" r="4" fill="#5B54E8" />
        <line x1="636" y1="430" x2="656" y2="430" stroke="#06AED4" strokeWidth="2.5" strokeLinecap="round" />


        <circle className="sy-node-halo" cx="430" cy="430" r="16" />
        <circle className="sy-node-ring" cx="190" cy="550" r="7" stroke="#5B54E8" />
        <circle className="sy-node-ring" cx="430" cy="430" r="8" stroke="#5B54E8" />
        <circle className="sy-node-ring" cx="210" cy="280" r="6" stroke="#8F89EE" />
        <circle className="sy-node-ring" cx="470" cy="295" r="7" stroke="#06AED4" />
        <circle className="sy-node-ring" cx="732" cy="430" r="6" stroke="#5B54E8" />
      </svg>
  </section>;
}
