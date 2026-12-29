"""Self-contained local research dashboard; no remote assets or network calls."""
from html import escape
from pathlib import Path
import base64
import hashlib
from .corpus import summary

STYLE = """
:root{font-family:ui-sans-serif,system-ui,sans-serif;color:#e4ebf3;background:#0c1420;color-scheme:dark}
*{box-sizing:border-box}body{margin:0}main{max-width:1240px;margin:auto;padding:40px 24px}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:24px;flex-wrap:wrap}
h1{font-size:36px;letter-spacing:-1.4px;margin:0 0 8px}p{color:#9aacc2;line-height:1.6;margin:0 0 16px}
small{color:#a3b5c9}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:12px;margin:28px 0}
.metric,section{border:1px solid #263447;background:#131e2e;border-radius:10px;padding:20px}
.metric strong{font-size:30px;display:block;color:#b2ead9;margin-top:8px}h2{font-size:19px;margin:0 0 15px}
.toolbar{display:flex;gap:16px;align-items:end;flex-wrap:wrap;margin:16px 0}
label{font-size:13px;color:#b9c8d7;display:block}select,input{display:block;background:#0c1420;border:1px solid #405069;color:#fff;padding:9px 12px;border-radius:6px;margin-top:6px;font:inherit}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:13px 10px;border-bottom:1px solid #253449;white-space:nowrap}
th{color:#9ab0c6;font-size:12px}td:last-child{white-space:normal}section{overflow:auto;margin:20px 0}
.bar{height:8px;background:#2a3a4e;border-radius:5px;min-width:85px;overflow:hidden}.bar i{height:100%;background:#65c9aa;display:block}
code{word-break:break-all;color:#b5d9d0}footer{font-size:12px;color:#91a2b8;margin-top:24px}.empty{padding:24px;text-align:center;color:#a3b5c9}
:focus-visible{outline:2px solid #82dec5;outline-offset:3px}[hidden]{display:none!important}
"""
SCRIPT = """
const search=document.querySelector('#search'), provenance=document.querySelector('#provenance');
const rows=Array.from(document.querySelectorAll('tbody tr[data-provenance]'));
function filter(){let n=0;for(const row of rows){const match=(provenance.value==='all'||row.dataset.provenance===provenance.value)&&row.textContent.toLowerCase().includes(search.value.toLowerCase());row.hidden=!match;if(match)n++;}document.querySelector('#shown').textContent=n+' release groups shown';document.querySelector('#empty').hidden=n!==0;}
search.addEventListener('input',filter);provenance.addEventListener('change',filter);filter();
"""


def hash_for_csp(value):
    return base64.b64encode(hashlib.sha256(value.encode()).digest()).decode()


def render(data):
    releases = data["releases"]
    real = sum(r["records"] for r in releases if r["provenance"] == "imported_unverified")
    synthetic = sum(r["records"] for r in releases if r["provenance"] == "synthetic")
    rows = []
    for r in releases:
        cells = [r["vendor"], r["build"], r["surface"], r["provenance"], str(r["records"]),
                 str(r["distinct_concept_evidence_pairs"]), str(r["distinct_fingerprints"]),
                 ", ".join(f"{k}: {v}" for k,v in r["coverage"].items())]
        rows.append('<tr data-provenance="'+escape(r["provenance"], quote=True)+'">'+''.join("<td>"+escape(c)+"</td>" for c in cells)+'</tr>')
    metrics = [("Evidence records", data["checkpoint"]["entries"]), ("Release groups", len(releases)),
               ("Imported, unverified", real), ("Synthetic", synthetic)]
    cards = "".join("<div class='metric'><small>"+escape(k)+"</small><strong>"+str(v)+"</strong></div>" for k,v in metrics)
    category_counts = {}
    for r in releases:
        for k,v in r["categories"].items():
            category_counts[k] = category_counts.get(k,0)+v
    categories = "".join("<tr><td>"+escape(k)+"</td><td>"+str(v)+"</td></tr>" for k,v in sorted(category_counts.items()))
    policy = "default-src 'none'; style-src 'sha256-"+hash_for_csp(STYLE)+"'; script-src 'sha256-"+hash_for_csp(SCRIPT)+"'; base-uri 'none'; form-action 'none'; connect-src 'none'"
    return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content=""" + chr(34) + policy + chr(34) + """><title>Umber Finch | Research corpus</title><style>"""+STYLE+"""</style></head><body><main><header><div><h1>Umber Finch</h1><p>Research corpus · Evidence provenance and release coverage</p></div><small>Offline snapshot</small></header><div class="metrics">"""+cards+"""</div><section><h2>Release intelligence</h2><div class="toolbar"><label>Search releases<input type="search" id="search" placeholder="Vendor, version, surface"></label><label>Provenance<select id="provenance"><option value="all">All evidence</option><option value="imported_unverified">Imported, unverified</option><option value="synthetic">Synthetic</option></select></label><small id="shown"></small></div><table><thead><tr><th>Vendor</th><th>Build</th><th>Surface</th><th>Provenance</th><th>Records</th><th>Concept pairs</th><th>Fingerprints</th><th>Coverage</th></tr></thead><tbody>"""+ "".join(rows)+"""</tbody></table><div id="empty" class="empty" hidden>No matching release groups.</div></section><section><h2>Category evidence</h2><p>Sum of distinct category/evidence pairs by release group; not unique devices or actual collection.</p><table><thead><tr><th>Category</th><th>Pair count</th></tr></thead><tbody>"""+categories+"""</tbody></table></section><section><h2>Ledger checkpoint</h2><p>Compare this digest with an independently stored or signed checkpoint.</p><code>"""+escape(data["checkpoint"]["head"])+"""</code></section><footer>Imported evidence is not independently authenticated. Synthetic data is not real-world evidence. Release labels are analyst-provided.</footer></main><script>"""+SCRIPT+"""</script></body></html>"""


def write_dashboard(ledger, out):
    data = summary(ledger)
    with Path(out).open("x", encoding="utf-8") as stream:
        stream.write(render(data))
    return {"schema": "umber-finch.dashboard-export/v1", "checkpoint": data["checkpoint"], "release_groups": len(data["releases"])}
