"""TTIB Night, kept local to Cipher Rose. No dependency on the CARE installation."""
BG, PANEL, FIELD = "#071c20", "#19363d", "#0d282d"
TEXT, MUTED, MINT = "#e1eee9", "#b0cbc2", "#a0f3cd"
INK, EDGE, ROSE = "#102c29", "#609b88", "#ffc0d4"
MARK_BACKING = "#fbfaf7"  # Keep the original carmine monogram readable.


def configure_desktop(root, style, family, pts, dp):
    # Native Windows theme engines can silently ignore button foreground/fill pairs.
    style.theme_use("clam")
    root.configure(background=BG)
    style.configure(".", background=BG, foreground=TEXT, font=(family, pts), focuscolor=MINT)
    style.configure("Rose.TFrame", background=BG)
    style.configure("Rose.TLabel", background=BG, foreground=TEXT, font=(family, pts))
    style.configure("Quiet.Rose.TLabel", foreground=MUTED)
    style.configure("Section.Rose.TLabel", foreground=MINT, font=(family, pts+2, "bold"))
    style.configure("TButton", foreground=TEXT, background=PANEL, bordercolor=EDGE,
                    darkcolor=PANEL, lightcolor=PANEL, padding=(dp(10), dp(5)), focuscolor=MINT)
    style.map("TButton", background=[("disabled", PANEL), ("pressed", INK), ("active", "#244953")],
              foreground=[("disabled", MUTED)], bordercolor=[("focus", MINT)])
    style.configure("Primary.TButton", foreground=INK, background=MINT, bordercolor=MINT,
                    darkcolor=MINT, lightcolor=MINT, focuscolor=INK, font=(family, pts, "bold"))
    style.map("Primary.TButton", background=[("disabled", PANEL), ("pressed", "#75cba7"), ("active", "#c1ffdf")],
              foreground=[("disabled", MUTED), ("!disabled", INK)])
    style.configure("TEntry", fieldbackground=FIELD, foreground=TEXT, insertcolor=MINT,
                    selectbackground=MINT, selectforeground=INK, bordercolor=EDGE, padding=dp(5))
    style.map("TEntry", bordercolor=[("focus", MINT)])
    style.configure("TScrollbar", background=PANEL, troughcolor=BG, arrowcolor=MINT)


REPORT_CSS = f"""
:root{{--bg:{BG};--panel:{PANEL};--text:{TEXT};--muted:{MUTED};--mint:{MINT};--edge:{EDGE};--review:{ROSE};color-scheme:dark}}
*{{box-sizing:border-box}}body{{margin:auto;max-width:58rem;padding:2rem clamp(1rem,5vw,3rem);
  color:var(--text);background:var(--bg);font:1.06rem/1.6 system-ui,sans-serif;overflow-wrap:anywhere}}
header{{border-top:3px solid var(--mint);border-bottom:1px solid var(--edge);padding:1.2rem 0;color:var(--muted)}}
h1,h2,h3,summary,a{{color:var(--mint)}}h1{{font-size:clamp(1.9rem,5vw,2.6rem);line-height:1.12;margin:.4em 0}}
h2{{margin:1.5em 0 .35em}}small,footer{{color:var(--muted)}}strong,b{{color:var(--text)}}li{{margin:.5em 0}}
details,article{{background:var(--panel);border-left:3px solid var(--edge);padding:.65rem 1rem;margin:.8rem 0}}
article.review{{border-color:var(--review)}}article.review b{{color:var(--review)}}summary{{cursor:pointer;font-weight:700}}
:focus-visible{{outline:2px solid var(--mint);outline-offset:3px}}a{{text-underline-offset:.18em}}
@media print{{:root{{--bg:white;--panel:white;--text:#111;--muted:#333;--mint:#133f35;--edge:#666;--review:#65273e;color-scheme:light}}
body{{max-width:none;margin:0;padding:0}}h2,h3,summary{{break-after:avoid}}}}
#pqc-summary{{border:1px solid var(--edge);border-top:4px solid var(--mint);border-radius:.55rem;
 background:var(--bg);padding:clamp(.8rem,3vw,1.5rem);margin:1rem 0}}
#pqc-summary h2{{margin:.15rem 0 .7rem}}#pqc-summary h3{{margin:1.05rem 0 .2rem}}
#pqc-summary p{{margin:.4rem 0;color:var(--muted)}}#pqc-summary ol{{padding-left:1.5rem;margin:.2rem 0}}
.pqc-counts{{margin:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,7.5rem),1fr));gap:.45rem}}
.pqc-counts div{{padding:.6rem;background:var(--panel);border-radius:.3rem}}
.pqc-counts dt{{font-size:.73rem;font-weight:700}}.pqc-counts dd{{margin:0;font-size:1.65rem;font-weight:700}}
""".strip()
