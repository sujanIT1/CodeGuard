export default function DesignSystem() {
  return (
    <main className="page" style={{ paddingTop: 'var(--s5)', paddingBottom: 'var(--s6)' }}>
      <header className="grid">
        <div className="c-1-8">
          <div className="label">CodeGuard / Design system</div>
          <h1 style={{ marginTop: 'var(--s3)' }}>Read the code. <em className="accent">Trust the fix.</em></h1>
        </div>
        <p className="c-1-5 lead" style={{ marginTop: 'var(--s4)' }}>
          Paper, ink and one accent. Rules instead of boxes, an asymmetric grid, three typefaces with one job each.
        </p>
      </header>
      <hr className="rule rule-strong" />
      <section className="grid">
        <div className="c-1-4"><div className="label">01 Type</div></div>
        <div className="c-5-8">
          <h2>Serif display for headings</h2>
          <p className="muted">Grotesk for body and interface. Mono for code, paths and labels.</p>
          <pre><code>{`cur.execute("SELECT * FROM users WHERE id=" + uid)`}</code></pre>
        </div>
      </section>
      <hr className="rule" />
      <section className="grid">
        <div className="c-1-4"><div className="label">02 Controls</div></div>
        <div className="c-5-8">
          <p><button className="btn btn-primary">Run scan</button>{' '}
             <button className="btn">Reject</button>{' '}
             <button className="btn" disabled>Disabled</button></p>
          <input className="field" placeholder="Username" aria-label="Username" />
          <p style={{ marginTop: 'var(--s3)' }}>
            <span className="tag tag-accent">Not fixed</span>{' '}<span className="tag">Verified</span></p>
        </div>
      </section>
      <hr className="rule" />
      <section className="grid">
        <div className="c-1-4"><div className="label">03 Table</div></div>
        <div className="c-5-8">
          <table className="plain">
            <thead><tr><th>Severity</th><th>Rule</th><th>File</th></tr></thead>
            <tbody>
              <tr><td className="accent">High</td><td>SQL injection</td><td><code>db.py:42</code></td></tr>
              <tr><td>Medium</td><td>Hardcoded secret</td><td><code>config.py:7</code></td></tr>
            </tbody>
          </table>
        </div>
      </section>
    </main>
  )
}