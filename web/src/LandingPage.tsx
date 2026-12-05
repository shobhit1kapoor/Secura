import { ArrowDown, ArrowRight, ArrowUpRight, BadgeCheck, Check, Fingerprint, GitBranch, KeyRound, Shield, ShieldCheck, WalletCards } from 'lucide-react'
import heroImage from './assets/secura-hero.png'
import './Landing.css'

type Props = { onSignIn: () => void; onLaunchDemo: () => void; demoBusy: boolean; demoError: string }

const steps = [
  { number: '01', title: 'Scope authority', copy: 'Give each agent a signed capability with clear actions, resources, and limits.', icon: GitBranch },
  { number: '02', title: 'Review intent', copy: 'Route sensitive operations into an approval flow before any protected effect is committed.', icon: Fingerprint },
  { number: '03', title: 'Prove the outcome', copy: 'Tie execution to a verifiable receipt and a tamper-evident evidence trail.', icon: BadgeCheck },
]

export default function LandingPage({ onSignIn, onLaunchDemo, demoBusy, demoError }: Props) {
  return <main className="landing-shell">
    <header className="landing-nav">
      <a className="landing-brand" href="#home" aria-label="Secura home"><span className="landing-brand-mark"><ShieldCheck size={20} /></span><span>SECURA</span></a>
      <nav aria-label="Landing page navigation"><a href="#approach">How it works</a><a href="#controls">Controls</a></nav>
      <button className="landing-signin" onClick={onSignIn}>Sign in <ArrowUpRight size={15} /></button>
    </header>

    <section className="landing-hero" id="home" style={{ backgroundImage: `linear-gradient(90deg, rgba(8,14,34,.96) 0%, rgba(8,14,34,.88) 42%, rgba(8,14,34,.2) 100%), url(${heroImage})` }}>
      <div className="hero-content">
        <div className="hero-eyebrow"><span className="hero-eyebrow-dot" /> AUTHORITY FOR AGENTIC SYSTEMS</div>
        <h1>Give agents room to act.<br /><em>Keep the authority yours.</em></h1>
        <p>Secura puts clear, reviewable boundaries around sensitive agent actions—from scoped permissions to signed evidence of what actually happened.</p>
        <div className="hero-actions"><button className="hero-primary" onClick={onLaunchDemo} disabled={demoBusy}>{demoBusy ? 'Starting secure demo…' : 'Launch the interactive demo'} <ArrowRight size={17} /></button><a className="hero-secondary" href="#approach">Explore the security model <ArrowDown size={15} /></a></div>
        {demoError && <div className="demo-launch-error" role="alert">{demoError} <button onClick={onLaunchDemo} disabled={demoBusy}>Try again</button></div>}
        <div className="hero-assurance"><Shield size={16} /><span>Local-first workspace</span><i /><span>Protected actions need explicit authority</span></div>
      </div>
      <div className="hero-side-note"><span>CONTROL PLANE</span><strong>Intent → Authority → Evidence</strong></div>
    </section>

    <section className="landing-proof" aria-label="Secura protection flow">
      <div className="proof-heading"><div><span className="section-kicker">A CONTROL PLANE, NOT A BLACK BOX</span><h2>Every sensitive action has a story you can verify.</h2></div><p>From request to receipt, Secura keeps the decision path visible and attributable.</p></div>
      <div className="proof-flow">
        <div className="proof-flow-intro"><span className="proof-icon"><WalletCards size={19} /></span><div><small>PROTECTED OPERATION</small><strong>Vendor payment request</strong></div></div>
        <div className="proof-node"><span className="proof-node-dot violet" /><small>POLICY</small><strong>Scoped capability</strong><span>Action + resource checked</span></div>
        <div className="proof-connector"><span /></div>
        <div className="proof-node"><span className="proof-node-dot amber" /><small>HUMAN REVIEW</small><strong>Approval decision</strong><span>Bound to current state</span></div>
        <div className="proof-connector"><span /></div>
        <div className="proof-node"><span className="proof-node-dot mint" /><small>EVIDENCE</small><strong>Signed receipt</strong><span>Ready to verify</span></div>
        <div className="proof-check"><Check size={15} /></div>
      </div>
      <div className="proof-caption"><KeyRound size={14} /><span>Authority is scoped. Decisions are reviewable. Outcomes leave evidence.</span><span className="proof-caption-status"><span /> Verified flow</span></div>
    </section>

    <section className="landing-approach" id="approach">
      <div className="approach-heading"><span className="section-kicker">HOW SECURA WORKS</span><h2>Control that follows the action.</h2><p>Each safeguard connects to an actual operation in the workspace.</p></div>
      <div className="approach-grid">{steps.map(({ number, title, copy, icon: Icon }) => <article className="approach-card" key={number}><div className="approach-card-top"><span>{number}</span><Icon size={19} /></div><h3>{title}</h3><p>{copy}</p></article>)}</div>
    </section>

    <section className="landing-controls" id="controls">
      <div className="controls-copy"><span className="section-kicker">BUILT AROUND REAL CONTROLS</span><h2>Make authority legible.</h2><p>One workspace brings together the controls and evidence needed to understand agent activity.</p></div>
      <div className="controls-list">
        <div><span className="control-icon"><GitBranch size={17} /></span><span><strong>Scoped capabilities</strong><small>Actions, resources, budgets, expiry, and revocation</small></span><Check size={16} /></div>
        <div><span className="control-icon"><Fingerprint size={17} /></span><span><strong>Human approval</strong><small>Review pending requests before protected changes</small></span><Check size={16} /></div>
        <div><span className="control-icon"><BadgeCheck size={17} /></span><span><strong>Verifiable evidence</strong><small>Receipts and checkpoints for committed operations</small></span><Check size={16} /></div>
      </div>
    </section>

    <section className="landing-cta"><div><span className="section-kicker">YOUR WORKSPACE IS READY</span><h2>Put the guardrails in the path.</h2><p>Start with a short-lived synthetic approver session. No token setup required.</p></div><button className="hero-primary" onClick={onLaunchDemo} disabled={demoBusy}>{demoBusy ? 'Starting…' : 'Launch demo'} <ArrowRight size={17} /></button></section>
    <footer className="landing-footer"><a className="landing-brand" href="#home"><span className="landing-brand-mark"><ShieldCheck size={18} /></span><span>SECURA</span></a><span>Protected-resource runtime</span><span>© Secura</span></footer>
  </main>
}
