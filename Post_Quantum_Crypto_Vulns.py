#!/usr/bin/env python3
"""
Post_Quantum_Crypto_Vulns.py — inventario criptográfico y de preparación post-cuántica (PQC).

Descubre los servicios cifrados de una lista de activos (nmap + NSE, testssl.sh, sslscan, crt.sh),
clasifica cada algoritmo según CNSA 2.0 / NIST IR 8547 (roto, débil, clásico vulnerable a un
ordenador cuántico o post-cuántico), asigna a cada servicio un nivel de preparación PQC (0–4),
correlaciona las vulnerabilidades con NVD, CISA KEV y FIRST EPSS y genera informes XLSX y HTML
nombrados con la fecha y hora de lanzamiento del escaneo.

Requisitos:  Python >= 3.10 · nmap (obligatorio) · testssl.sh 3.3dev+ y sslscan (recomendados)
             pip install requests openpyxl cryptography

Uso:         python3 Post_Quantum_Crypto_Vulns.py -i activos.txt [-o informes] [--help]

Escanee únicamente activos para los que disponga de autorización expresa.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse
import argparse
import concurrent.futures as cf
import datetime as dt
import html
import ipaddress
import json
import logging
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET

try:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    import requests
except ImportError:  # pragma: no cover
    sys.exit("Faltan dependencias:  pip install requests openpyxl cryptography")

__version__ = "1.0.0"

# Plantilla, estilos y aplicación JavaScript del informe HTML (incrustados para que el script sea autocontenido)
_REPORT_HTML = '<!DOCTYPE html>\n<html lang="es">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n<title>Inventario criptográfico · {{STAMP}}</title>\n<style>{{CSS}}</style>\n</head>\n<body>\n<header>\n  <h1>Inventario criptográfico y preparación post-cuántica</h1>\n  <div class="mut">Escaneo lanzado el {{STAMP}} · referencia: aviso NSA PP-26-4956, CNSA 2.0, NIST IR 8547, EO 14412</div>\n</header>\n<div class="kpis" id="kpis"></div>\n<div class="lv" id="lv"></div>\n\n<div class="top">\n  <nav>{{NAV}}</nav>\n  <div class="gbar">\n    <label>Activo</label><select id="g-asset"></select>\n    <label>Endpoint</label><select id="g-ep"></select>\n    <label>Riesgo mínimo</label>\n    <select id="g-risk">\n      <option value="-1">Todos</option><option value="5">Crítico</option><option value="4">Alto o superior</option>\n      <option value="3">Medio o superior</option><option value="2">Bajo o superior</option>\n    </select>\n    <input id="g-q" placeholder="Buscar en todo el informe…">\n    <button class="btn" id="g-clr">Quitar filtros</button>\n    <span class="chip" id="g-chip" style="background:none;color:var(--acc)"></span>\n  </div>\n</div>\n\n<section id="s-resumen" class="on">\n  <div id="summary"></div>\n  <p class="mut">Los filtros globales (activo, endpoint, riesgo mínimo, búsqueda) acotan todas las pestañas y los\n  indicadores. Cada tabla admite filtro por columna, ordenación, paginación y exportación a CSV de la vista filtrada.\n  Pulse cualquier activo, endpoint o vulnerabilidad para ver su detalle.</p>\n</section>\n<section id="s-byasset"></section>\n<section id="s-byvuln"></section>\n<section id="s-detail">\n  <div class="det">\n    <aside class="side"><input id="sq" placeholder="Buscar activo, endpoint, servicio…"><div id="slist"></div></aside>\n    <div class="main" id="dmain"></div>\n  </div>\n</section>\n{{SECTIONS}}\n\n<footer>Fuentes: nmap (NSE), testssl.sh, sslscan, crt.sh · CVE: NVD (nvd.nist.gov), CISA KEV\n(cisa.gov/known-exploited-vulnerabilities-catalog), FIRST EPSS (first.org/epss). Los CVE obtenidos por versión de\nbanner pueden ser falsos positivos si la distribución aplica parches sin cambiar la versión.</footer>\n\n<script id="data" type="application/json">{{DATA}}</script>\n<script>{{JS}}</script>\n</body>\n</html>\n'
_REPORT_CSS = ":root{--bg:#0b1220;--panel:#111a2e;--panel2:#0f172a;--line:#1f2a44;--txt:#e5e7eb;--mut:#94a3b8;--acc:#60a5fa}\n*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--txt)}\nheader{padding:22px 28px 6px}h1{font-size:22px;margin:0 0 4px}h2{font-size:18px;margin:0 0 6px}.mut{color:var(--mut)}\n.kpis{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:10px;padding:10px 28px}\n.kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 14px}\n.kpi b{display:block;font-size:22px;font-variant-numeric:tabular-nums}.kpi span{color:var(--mut);font-size:12px}\n.lv{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:4px 28px 10px}\n.lv div{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px 12px}\n.lv b{font-size:18px;display:block}.lv span{font-size:12px;color:var(--mut)}\n.top{position:sticky;top:0;z-index:5;background:var(--bg);border-bottom:1px solid var(--line)}\nnav{display:flex;flex-wrap:wrap;gap:6px;padding:10px 28px 6px}\nnav button,.btn{background:var(--panel);color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:6px 11px;cursor:pointer;font:inherit;font-size:13px}\nnav button.on{border-color:var(--acc);color:var(--acc)}nav button small{color:var(--mut)}\n.btn:hover,nav button:hover{border-color:#334155}\n.gbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:4px 28px 10px}\n.gbar label{font-size:12px;color:var(--mut)}\nselect,input{background:var(--panel);border:1px solid var(--line);color:var(--txt);border-radius:8px;padding:6px 9px;font:inherit;font-size:13px}\n.gbar select{max-width:280px}.gbar input{width:260px}\n.chip{display:inline-block;background:#1e3a8a;color:#dbeafe;border-radius:999px;padding:2px 10px;font-size:12px;margin-left:4px}\nsection{display:none;padding:12px 28px 40px}section.on{display:block}\n.bar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:8px}\n.wrap{overflow:auto;max-height:72vh;border:1px solid var(--line);border-radius:10px}\ntable{border-collapse:collapse;width:100%;font-size:12.5px}\nthead th{position:sticky;top:0;background:var(--panel2);color:var(--mut);text-align:left;font-weight:600;padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap;text-transform:uppercase;font-size:11px;letter-spacing:.03em;z-index:1}\nthead tr.f th{top:31px;padding:4px 6px;text-transform:none}\nthead tr.f input,thead tr.f select{width:100%;min-width:70px;padding:3px 6px;font-size:12px;border-radius:6px}\nth.s{cursor:pointer}th.s:after{content:' ↕';opacity:.35}th.asc:after{content:' ↑';opacity:1}th.desc:after{content:' ↓';opacity:1}\ntd{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;min-width:64px;max-width:460px;overflow-wrap:break-word}\ntd.wide{min-width:300px}tr:hover td{background:#13203a}a{color:var(--acc)}a.lnk{cursor:pointer;text-decoration:none;border-bottom:1px dotted var(--acc)}\n.b{display:inline-block;padding:2px 8px;border-radius:999px;font-weight:600;font-size:11px;white-space:nowrap}\n.r-CRÍTICO,.r-P1{background:#7f1d1d;color:#fff}.r-ALTO,.r-P2{background:#c2410c;color:#fff}\n.r-MEDIO,.r-P3{background:#facc15;color:#1f2937}.r-BAJO,.r-P4{background:#bfdbfe;color:#1e3a8a}\n.r-INFO{background:#334155;color:#e5e7eb}.r-OK{background:#bbf7d0;color:#14532d}\n.l0{background:#7f1d1d;color:#fff}.l1{background:#c2410c;color:#fff}.l2{background:#facc15;color:#1f2937}.l3{background:#bfdbfe;color:#1e3a8a}.l4{background:#bbf7d0;color:#14532d}\n.pager{display:flex;gap:8px;align-items:center;margin-top:8px;font-size:13px}\npre{white-space:pre-wrap;word-break:break-word;background:#0a0f1c;border:1px solid var(--line);border-radius:8px;padding:10px;margin:6px 0;font-size:12px;max-height:420px;overflow:auto}\ndetails.cell summary{cursor:pointer;color:var(--mut)}\n.det{display:grid;grid-template-columns:330px 1fr;gap:16px;align-items:start}\n.side{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px;position:sticky;top:120px;max-height:calc(100vh - 140px);overflow:auto}\n.side input{width:100%;margin-bottom:8px}\n.ai{padding:7px 8px;border-radius:8px;cursor:pointer;font-weight:600;display:flex;justify-content:space-between;gap:6px;align-items:center}\n.ei{padding:5px 8px 5px 20px;border-radius:8px;cursor:pointer;font-size:12.5px;display:flex;justify-content:space-between;gap:6px;align-items:center}\n.ai:hover,.ei:hover{background:#13203a}.sel{background:#1e293b;outline:1px solid var(--acc)}\n.ei .s{color:var(--mut);font-size:11.5px;display:block;font-weight:400}\n.main{min-width:0}.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin-bottom:12px}\n.info{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:8px 18px;margin-top:10px}\n.info div>span:first-child{display:block;color:var(--mut);font-size:11.5px;text-transform:uppercase;letter-spacing:.03em}\n.crumb{font-size:13px;color:var(--mut);margin-bottom:6px}.crumb a{cursor:pointer}\ndetails.sec{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin-bottom:10px}\ndetails.sec>summary{cursor:pointer;padding:10px 14px;font-weight:600;display:flex;gap:8px;align-items:center}\ndetails.sec>div{padding:0 14px 14px}\n.mt input{margin:2px 0 8px;width:280px}.mt .wrap{max-height:52vh}\n.empty{color:var(--mut);padding:8px 0}\ntable.vt tr.grp{cursor:pointer}table.vt tr.grp td{border-bottom:1px solid var(--line)}table.vt tr.grp.op td{background:#16233f}\ntable.vt td.tg{width:28px;min-width:28px;color:var(--acc);font-size:14px}table.vt tr.gd>td{background:#0d1528;padding:12px 16px 16px;max-width:none}\n.gdin h4{margin:12px 0 4px}.gdin{max-width:calc(100vw - 130px);overflow-x:auto}\n.vwrap{max-height:none;overflow:visible}table.vt>thead th{top:var(--toph,0px)}.vb select{max-width:260px}\ntable.meta td{border:none;padding:3px 12px 3px 0}footer{padding:10px 28px 30px;color:var(--mut);font-size:12px}\n"
_REPORT_JS = "const D=JSON.parse(document.getElementById('data').textContent);\nconst SEP=' | ';const RO={'CRÍTICO':5,'ALTO':4,'MEDIO':3,'BAJO':2,'INFO':1,'OK':0};\nconst RISK_COLS=['riesgo','peor_riesgo','prioridad'];const WIDE=['descripcion','remediacion','descripcion_nvd','evidencia','detalle','hallazgo','valor','accion','clasificacion','recomendacion'];\nconst esc=s=>String(s??'').replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\nconst rk=v=>typeof v!=='string'?null:(/^P[1-4]/.test(v)?v.slice(0,2):(v in RO?v:null));\nconst rord=v=>v in RO?RO[v]:(/^P[1-4]/.test(v||'')?6-(+v[1]):-1);\nconst list=v=>String(v??'').split(SEP).filter(Boolean);\nconst G={asset:'',ep:'',risk:-1,q:''};\nfunction rowRisk(r){for(const k of RISK_COLS){if(r[k]!=null&&r[k]!=='')return rord(r[k]);}return null;}\nfunction txt(r){if(r.__t===undefined)Object.defineProperty(r,'__t',{value:Object.values(r).join(' ').toLowerCase()});return r.__t;}\nfunction passG(r,cols){const ks=cols.map(c=>c[0]);\n if(G.asset&&ks.includes('activo')&&!list(r.activo).includes(G.asset))return false;\n if(G.ep&&ks.includes('endpoint')&&!list(r.endpoint).includes(G.ep))return false;\n if(G.risk>=0){const x=rowRisk(r);if(x!==null&&x<G.risk)return false;}\n if(G.q&&!txt(r).includes(G.q))return false;return true;}\nfunction badge(v){const k=rk(v);return k?`<span class=\"b r-${k}\">${esc(v)}</span>`:esc(v);}\nfunction lvBadge(v){const m=/^(\\d)/.exec(v||'');return m?`<span class=\"b l${m[1]}\">${esc(v)}</span>`:esc(v);}\nfunction longTxt(v,pre){v=String(v);if(pre)return v.length>600?`<details class=\"cell\"><summary>${esc(v.slice(0,160))}…</summary><pre>${esc(v)}</pre></details>`:`<pre>${esc(v)}</pre>`;\n return v.length>320?`<details class=\"cell\"><summary>${esc(v.slice(0,220))}…</summary>${esc(v)}</details>`:esc(v);}\nfunction cell(k,v,r){if(v===null||v===undefined)v='';\n if(RISK_COLS.includes(k)&&rk(v))return `<td data-v=\"${rord(v)}\">${badge(v)}</td>`;\n if(k==='nivel_pqc'||k==='nivel_min')return `<td>${lvBadge(v)}</td>`;\n if(k==='endpoint'&&v)return '<td>'+list(v).map(e=>`<a class=\"lnk\" data-ep=\"${esc(e)}\">${esc(e)}</a>`).join('<br>')+'</td>';\n if(k==='activo'&&v)return '<td>'+list(v).map(a=>`<a class=\"lnk\" data-asset=\"${esc(a)}\">${esc(a)}</a>`).join('<br>')+'</td>';\n if((k==='cve'||k==='cves')&&v)return '<td>'+String(v).split(/[ ,]+/).filter(Boolean).map(c=>/^CVE-/.test(c)?`<a href=\"https://nvd.nist.gov/vuln/detail/${esc(c)}\" target=\"_blank\" rel=\"noopener\">${esc(c)}</a>`:esc(c)).join(' ')+'</td>';\n if(k==='url'&&v)return `<td><a href=\"${esc(v)}\" target=\"_blank\" rel=\"noopener\">NVD</a></td>`;\n if(k==='vuln_id'&&v)return `<td><a class=\"lnk\" data-vuln=\"${esc(v)}\" title=\"Ver en la vista por vulnerabilidad\">${esc(v)}</a></td>`;\n if((k==='epss'||k==='epss_max')&&typeof v==='number')return `<td data-v=\"${v}\">${v.toFixed(4)}</td>`;\n if(k==='percentil'&&typeof v==='number')return `<td data-v=\"${v}\">${(v*100).toFixed(1)}%</td>`;\n if(k==='salida')return `<td>${longTxt(v,true)}</td>`;\n return `<td${WIDE.includes(k)?' class=\"wide\"':''}>${longTxt(v)}</td>`;}\nfunction cmp(a,b){const x=a??'',y=b??'';const nx=typeof x==='number'?x:parseFloat(x),ny=typeof y==='number'?y:parseFloat(y);\n if(!isNaN(nx)&&!isNaN(ny)&&String(x).trim()!==''&&String(y).trim()!==''&&/^[-\\d.]+$/.test(String(x))&&/^[-\\d.]+$/.test(String(y)))return nx-ny;\n return String(x).localeCompare(String(y),'es',{numeric:true});}\nfunction sortVal(k,v){return RISK_COLS.includes(k)?rord(v):v;}\n\n/* ---------- tablas principales ---------- */\nconst T={};\nfunction buildTable(key){const cols=D.cols[key],rows=D.tables[key]||[];const sec=document.getElementById('s-'+key);\n const st=T[key]={key,cols,rows,sort:null,dir:1,page:0,size:100,cf:{},filtered:rows};\n const opts={};cols.forEach(([k])=>{const vals=new Set();for(const r of rows){const v=r[k];if(v!==''&&v!=null){if(k==='endpoint'||k==='activo')list(v).forEach(x=>vals.add(x));else vals.add(String(v));}if(vals.size>25)break;}\n  if(vals.size>0&&vals.size<=25&&[...vals].every(x=>x.length<60))opts[k]=[...vals].sort((a,b)=>RISK_COLS.includes(k)?rord(b)-rord(a):a.localeCompare(b,'es',{numeric:true}));});\n sec.innerHTML=`<div class=\"bar\"><b>${esc(D.titles[key])}</b><span class=\"mut\"><span class=\"cnt\"></span></span>\n  <button class=\"btn\" data-act=\"csv\">Exportar CSV (vista filtrada)</button><button class=\"btn\" data-act=\"clr\">Limpiar filtros de columna</button></div>\n  <div class=\"wrap\"><table><thead><tr>${cols.map(([k,l])=>`<th class=\"s\" data-k=\"${k}\">${esc(l)}</th>`).join('')}</tr>\n  <tr class=\"f\">${cols.map(([k])=>`<th>${opts[k]?`<select data-cf=\"${k}\"><option value=\"\">(todos)</option>${opts[k].map(o=>`<option>${esc(o)}</option>`).join('')}</select>`:`<input data-cf=\"${k}\" placeholder=\"filtrar\">`}</th>`).join('')}</tr></thead><tbody></tbody></table></div>\n  <div class=\"pager\"></div>`;\n sec.querySelectorAll('th.s').forEach(th=>th.onclick=()=>{const k=th.dataset.k;if(st.sort===k)st.dir*=-1;else{st.sort=k;st.dir=RISK_COLS.includes(k)?-1:1;}\n  sec.querySelectorAll('th.s').forEach(x=>x.classList.remove('asc','desc'));th.classList.add(st.dir>0?'asc':'desc');st.page=0;refresh(key);});\n sec.querySelectorAll('[data-cf]').forEach(el=>el.addEventListener('input',()=>{st.cf[el.dataset.cf]={v:el.value.toLowerCase(),sel:el.tagName==='SELECT'};st.page=0;refresh(key);}));\n sec.querySelector('[data-act=csv]').onclick=()=>csv(key);\n sec.querySelector('[data-act=clr]').onclick=()=>{st.cf={};sec.querySelectorAll('[data-cf]').forEach(e=>e.value='');refresh(key);};\n refresh(key);}\nfunction passCF(r,st){for(const k in st.cf){const f=st.cf[k];if(!f.v)continue;const v=r[k];\n if(f.sel){const vs=(k==='endpoint'||k==='activo')?list(v).map(x=>x.toLowerCase()):[String(v??'').toLowerCase()];if(!vs.includes(f.v))return false;}\n else if(!String(v??'').toLowerCase().includes(f.v))return false;}return true;}\nfunction refresh(key){const st=T[key];if(!st)return;const sec=document.getElementById('s-'+key);\n let f=st.rows.filter(r=>passG(r,st.cols)&&passCF(r,st));\n if(st.sort){const k=st.sort;f=[...f].sort((a,b)=>cmp(sortVal(k,a[k]),sortVal(k,b[k]))*st.dir);}\n st.filtered=f;const size=st.size||f.length||1;const pages=Math.max(1,Math.ceil(f.length/size));if(st.page>=pages)st.page=pages-1;\n const slice=f.slice(st.page*size,st.page*size+size);\n sec.querySelector('tbody').innerHTML=slice.map(r=>'<tr>'+st.cols.map(([k])=>cell(k,r[k],r)).join('')+'</tr>').join('')||`<tr><td colspan=\"${st.cols.length}\" class=\"empty\">Sin resultados con los filtros actuales</td></tr>`;\n sec.querySelector('.cnt').textContent=`${f.length} de ${st.rows.length} filas`;\n sec.querySelector('.pager').innerHTML=`<button class=\"btn\" ${st.page<=0?'disabled':''} data-p=\"-1\">◀ Anterior</button>\n  <span>Página ${st.page+1} de ${pages}</span><button class=\"btn\" ${st.page>=pages-1?'disabled':''} data-p=\"1\">Siguiente ▶</button>\n  <label class=\"mut\">Filas por página <select data-ps>${[50,100,250,500,0].map(n=>`<option value=\"${n}\" ${n===st.size?'selected':''}>${n||'Todas'}</option>`).join('')}</select></label>`;\n sec.querySelectorAll('[data-p]').forEach(b=>b.onclick=()=>{st.page+=+b.dataset.p;refresh(key);});\n sec.querySelector('[data-ps]').onchange=e=>{st.size=+e.target.value;st.page=0;refresh(key);};\n const nb=document.querySelector(`nav button[data-t=\"s-${key}\"] small`);if(nb)nb.textContent=`(${f.length})`;}\nfunction csv(key){const st=T[key];const q=v=>{v=String(v??'');return /[\",;\\n]/.test(v)?'\"'+v.replace(/\"/g,'\"\"')+'\"':v;};\n const out=[st.cols.map(c=>q(c[1])).join(';')].concat(st.filtered.map(r=>st.cols.map(([k])=>q(r[k])).join(';')));\n const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\\ufeff'+out.join('\\n')],{type:'text/csv;charset=utf-8'}));\n a.download=`${D.meta.stamp}_${key}${G.asset?'_'+G.asset.replace(/[^\\w.-]+/g,'_'):''}.csv`;a.click();}\n\n/* ---------- KPIs reactivos al filtro global ---------- */\nfunction kpis(){const F=k=>(D.tables[k]||[]).filter(r=>passG(r,D.cols[k]));const p=F('posture'),s=F('services'),c=F('cves'),fi=F('findings'),ce=F('certs');\n const uniq=a=>new Set(a).size;\n const K=[['Activos',uniq(F('assets').map(r=>r.activo))],['Servicios abiertos',s.length],['Endpoints TLS',s.filter(r=>String(r.tipo).startsWith('TLS')).length],\n ['Endpoints SSH',s.filter(r=>r.tipo==='SSH').length],['Con KEX híbrido PQ',p.filter(r=>r.pq_hibrido==='Sí').length],['TLS sin TLS 1.3',p.filter(r=>r.tls13==='No').length],\n ['Hallazgos críticos/altos',fi.filter(r=>r.riesgo==='CRÍTICO'||r.riesgo==='ALTO').length],['CVE únicos',uniq(c.map(r=>r.cve))],['CVE en CISA KEV',uniq(c.filter(r=>r.kev==='Sí').map(r=>r.cve))],\n ['CVE con EPSS ≥ 10 %',uniq(c.filter(r=>(r.epss||0)>=0.1).map(r=>r.cve))],['Certificados cuántico-vulnerables',ce.filter(r=>r.vuln_cuantica==='Sí').length]];\n document.getElementById('kpis').innerHTML=K.map(([k,v])=>`<div class=\"kpi\"><b>${v}</b><span>${esc(k)}</span></div>`).join('');\n const lv=[0,0,0,0,0];p.forEach(r=>{const m=/^(\\d)/.exec(r.nivel_pqc||'');if(m)lv[+m[1]]++;});\n document.getElementById('lv').innerHTML=D.meta.levels.map((l,i)=>`<div><b>${lv[i]}</b><span>${esc(l)}</span></div>`).join('');}\n\n/* ---------- filtros globales ---------- */\nfunction fillGlobal(){const sa=document.getElementById('g-asset'),se=document.getElementById('g-ep');\n sa.innerHTML='<option value=\"\">Todos los activos</option>'+D.tables.assets.map(a=>`<option ${a.activo===G.asset?'selected':''}>${esc(a.activo)}</option>`).join('');\n const eps=Object.values(D.eps).filter(e=>!G.asset||list(e.asset).includes(G.asset));\n se.innerHTML='<option value=\"\">Todos los endpoints</option>'+eps.map(e=>`<option value=\"${esc(e.id)}\" ${e.id===G.ep?'selected':''}>${esc(e.id)} · ${esc(e.service)}</option>`).join('');}\nfunction applyGlobal(){Object.keys(T).forEach(refresh);kpis();renderSide();renderView('asset');renderView('vuln');\n const n=[G.asset&&'activo',G.ep&&'endpoint',G.risk>=0&&'riesgo',G.q&&'texto'].filter(Boolean);\n document.getElementById('g-chip').textContent=n.length?'Filtro global: '+n.join(', '):'';}\nfunction setAsset(a){G.asset=a;if(G.ep&&D.eps[G.ep]&&!list(D.eps[G.ep].asset).includes(a))G.ep='';fillGlobal();applyGlobal();}\n\n/* ---------- vista de detalle ---------- */\nlet CUR=null;\nfunction epRows(key,id){return (D.tables[key]||[]).filter(r=>list(r.endpoint).includes(id));}\nfunction mt(rows,cols,opt={}){if(!rows.length)return `<div class=\"empty\">${opt.empty||'Sin datos'}</div>`;\n const hasR=cols.some(c=>RISK_COLS.includes(c[0]));const rv=hasR?[...new Set(rows.map(r=>r[cols.find(c=>RISK_COLS.includes(c[0]))[0]]).filter(Boolean))]:[];\n return `<div class=\"mt\"><input class=\"mtf\" placeholder=\"Filtrar estas ${rows.length} filas…\">${hasR&&rv.length>1?` <select class=\"mtr\"><option value=\"\">Todos los riesgos</option>${rv.sort((a,b)=>rord(b)-rord(a)).map(v=>`<option>${esc(v)}</option>`).join('')}</select>`:''}\n <div class=\"wrap\"><table><thead><tr>${cols.map(([k,l])=>`<th class=\"s ms\" data-k=\"${k}\">${esc(l)}</th>`).join('')}</tr></thead><tbody>\n ${rows.map(r=>`<tr data-r=\"${esc(r[(cols.find(c=>RISK_COLS.includes(c[0]))||[''])[0]]??'')}\">`+cols.map(([k])=>cell(k,r[k],r)).join('')+'</tr>').join('')}</tbody></table></div></div>`;}\nfunction sec(title,body,count,risk,open){return `<details class=\"sec\" ${open?'open':''}><summary>${esc(title)} <span class=\"chip\">${count}</span>${risk?' '+badge(risk):''}</summary><div>${body}</div></details>`;}\nfunction worstOf(rows,k='riesgo'){let w=null;rows.forEach(r=>{if(rk(r[k])&&(w===null||rord(r[k])>rord(w)))w=r[k];});return w;}\nconst C=k=>D.cols[k];const pick=(k,ks)=>C(k).filter(c=>ks.includes(c[0]));\nfunction kv(pairs){return '<div class=\"info\">'+pairs.filter(p=>p[1]!==''&&p[1]!=null&&p[1]!==undefined).map(([k,v,raw])=>`<div><span>${esc(k)}</span>${raw?v:esc(v)}</div>`).join('')+'</div>';}\nfunction openEp(id,push=true){const e=D.eps[id];if(!e)return;CUR={type:'ep',id};tab('s-detail');renderSide();\n const inv=epRows('inventory',id),fi=epRows('findings',id),cv=epRows('cves',id),ce=epRows('certs',id),ct=epRows('crtsh',id),ts=epRows('testssl_full',id),ns=epRows('nse',id),post=epRows('posture',id)[0]||{};\n const byC=cs=>inv.filter(r=>cs.some(c=>r.componente.startsWith(c)));\n const invCols=pick('inventory',['componente','algoritmo','detalle','riesgo','clasificacion','vuln_cuantica','cnsa2','recomendacion','plazo','fuentes']);\n const order=Object.values(D.eps).filter(x=>!G.asset||list(x.asset).includes(G.asset)).map(x=>x.id);const i=order.indexOf(id);\n const nav=`<button class=\"btn\" ${i<=0?'disabled':''} onclick=\"openEp('${i>0?esc(order[i-1]).replace(/'/g,\"\\\\'\"):''}')\">◀</button> <button class=\"btn\" ${i<0||i>=order.length-1?'disabled':''} onclick=\"openEp('${i>=0&&i<order.length-1?esc(order[i+1]).replace(/'/g,\"\\\\'\"):''}')\">▶</button>`;\n const pq=Object.entries(e.pq_probe||{}).map(([g,v])=>`${g}: ${v?'Sí':'No'}`).join(' · ');\n let h=`<div class=\"card\"><div class=\"crumb\">${list(e.asset).map(a=>`<a class=\"lnk\" data-asset=\"${esc(a)}\">${esc(a)}</a>`).join(' / ')} › ${esc(id)} <span style=\"float:right\">${nav}</span></div>\n <h2>${esc(id)} ${e.worst?badge(e.worst):''} ${e.level_label?lvBadge(e.level_label):''}</h2>\n <div class=\"mut\">${esc([e.service,e.product,e.version].filter(Boolean).join(' · '))}</div>\n ${kv([['IP',e.ip],['Hostname',e.hostname],['Puerto / protocolo',e.port+'/'+e.proto],['Tipo criptográfico',e.tls?('TLS'+(e.starttls?' (STARTTLS '+e.starttls+')':'')):(e.ssh?'SSH':'Sin cifrado detectado')],\n  ['Información adicional',e.extrainfo],['CPE',(e.cpes||[]).join(', ')],['Nota testssl',e.grades.testssl],['Nota nmap',e.grades.nmap],['KEM PQ (testssl)',e.grades.testssl_kem],['Sonda ML-KEM (OpenSSL)',pq],\n  ['Acción prioritaria',e.action],['Hallazgos',fi.length],['CVE',new Set(cv.map(r=>r.cve)).size],['CVE en KEV',new Set(cv.filter(r=>r.kev==='Sí').map(r=>r.cve)).size]])}</div>`;\n if(post.endpoint)h+=sec('Postura PQC',kv(C('posture').filter(c=>!['activo','endpoint','ip','puerto'].includes(c[0])).map(([k,l])=>[l,RISK_COLS.includes(k)?badge(post[k]):(k==='nivel_pqc'?lvBadge(post[k]):esc(post[k])),true])),1,post.peor_riesgo,true);\n h+=sec('Hallazgos',mt(fi,pick('findings',['riesgo','fuente','hallazgo','descripcion','remediacion','cves','detalle','id'])),fi.length,worstOf(fi),true);\n h+=sec('Vulnerabilidades (CVE)',mt(cv,pick('cves',['prioridad','cve','nombre','descripcion','remediacion','cvss','severidad','epss','percentil','kev','kev_limite','ransomware','origen','confianza','cwe','evidencia'])),new Set(cv.map(r=>r.cve)).size,worstOf(cv,'prioridad'),cv.length>0);\n if(e.tls){const p=byC(['Protocolo']),s=byC(['Suite']),k=byC(['Grupo','Parámetros DH']),c=byC(['Clave pública','Firma']);\n  h+=sec('Protocolos',mt(p,invCols),p.length,worstOf(p),true);\n  h+=sec('Suites de cifrado',mt(s,invCols),s.length,worstOf(s),false);\n  h+=sec('Intercambio de claves (grupos, KEM, DH)',mt(k,invCols)+(pq?`<p class=\"mut\">Sonda ML-KEM directa: ${esc(pq)}</p>`:''),k.length,worstOf(k),true);\n  h+=sec('Certificado',(ce[0]?kv(C('certs').filter(c=>!['activo','endpoint'].includes(c[0])).map(([kk,l])=>[l,RISK_COLS.includes(kk)?badge(ce[0][kk]):esc(ce[0][kk]),true])):'')+mt(c,invCols)\n   +'<h4>Certificado según cada herramienta</h4>'+mt(e.certs_src.map(x=>({fuente:x.source,sujeto:x.subject,san:x.san,clave:((x.key_type||'')+' '+(x.key_bits||'')).trim(),firma:x.sig_alg,desde:x.not_before,hasta:x.not_after,emisor:x.issuer,serie:x.serial})),[['fuente','Fuente'],['sujeto','Sujeto'],['san','SAN'],['clave','Clave'],['firma','Firma'],['desde','Desde'],['hasta','Hasta'],['emisor','Emisor'],['serie','Serie']]),ce.length,worstOf(c.concat(ce)),true);\n  h+=sec('Certificate Transparency (crt.sh)',mt(ct,pick('crtsh',['crt_id','estado','common_name','san','issuer','not_before','not_after','key_type','key_bits','sig_alg','riesgo','visto_en_servidor','serial']),{empty:'Sin datos de crt.sh (activo sin nombre DNS, consulta desactivada o sin conexión)'}),ct.length,worstOf(ct),false);}\n if(e.ssh){const s=byC(['SSH']);h+=sec('Algoritmos SSH',mt(s,invCols)+mt((e.ssh_hostkeys||[]).map(x=>({tipo:x.type,bits:x.bits,huella:x.fingerprint})),[['tipo','Clave de host'],['bits','Bits'],['huella','Huella']],{empty:''}),s.length,worstOf(s),true);}\n h+=sec('Evidencias nmap (salida de los NSE)',ns.map(r=>`<details class=\"sec\"><summary>${esc(r.script)}</summary><div><pre>${esc(r.salida)}</pre></div></details>`).join('')||'<div class=\"empty\">Sin salidas NSE</div>',ns.length,null,false);\n h+=sec('testssl.sh (todos los resultados)',mt(ts,pick('testssl_full',['id','severidad','riesgo','cve','cwe','hallazgo']),{empty:'testssl no se ejecutó en este endpoint'}),ts.length,worstOf(ts),false);\n h+=sec('Ficheros de evidencia en bruto',(e.raw_files||[]).map(f=>`<div><code>${esc(f)}</code></div>`).join('')||'<div class=\"empty\">—</div>',(e.raw_files||[]).length,null,false);\n document.getElementById('dmain').innerHTML=h;if(push)history.replaceState(null,'','#ep='+encodeURIComponent(id));window.scrollTo({top:0});}\nfunction openAsset(a,push=true){const ar=D.tables.assets.find(x=>x.activo===a);if(!ar)return;CUR={type:'asset',id:a};tab('s-detail');renderSide();\n const eps=list(ar.endpoint);const R=k=>(D.tables[k]||[]).filter(r=>list(r.activo).includes(a));\n const post=R('posture'),svc=R('services'),fi=R('findings'),cv=R('cves'),ct=R('crtsh'),ce=R('certs'),vu=D.tables.by_asset.filter(r=>r.activo===a&&r.vuln_id);\n let h=`<div class=\"card\"><div class=\"crumb\">Activo</div><h2>${esc(a)} ${ar.peor_riesgo?badge(ar.peor_riesgo):''} ${ar.nivel_min?lvBadge(ar.nivel_min):''}</h2>\n <div class=\"mut\">${esc(ar.tipo)} · ${esc(ar.estado)}</div>\n ${kv([['Endpoints',ar.n_endpoints],['TLS',ar.n_tls],['SSH',ar.n_ssh],['Hallazgos C/A/M/B',`${ar.n_criticos}/${ar.n_altos}/${ar.n_medios}/${ar.n_bajos}`],['CVE',ar.n_cves],['CVE en KEV',ar.n_kev],['EPSS máx.',ar.epss_max==null?'':ar.epss_max.toFixed(4)],['Certs. caducados / <30 d',ar.certs_caducan],['Certs. en CT',ar.n_crtsh]])}\n <p><button class=\"btn\" onclick=\"setAsset('${esc(a).replace(/'/g,\"\\\\'\")}');tab('s-findings')\">Filtrar todo el informe por este activo</button></p></div>`;\n h+=sec('Servicios y endpoints',mt(svc,pick('services',['endpoint','puerto','proto','servicio','producto','version','tipo','cpes'])),svc.length,null,true);\n h+=sec('Postura PQC',mt(post,pick('posture',['endpoint','tipo','protocolos','tls13','pq_hibrido','mlkem1024','peor_riesgo','nivel_pqc','accion'])),post.length,worstOf(post,'peor_riesgo'),true);\n h+=sec('Vulnerabilidades del activo',`<p><a class=\"lnk\" onclick=\"openAssetView('${esc(a).replace(/'/g,\"\\\\'\")}')\">Ver en la vista por activo</a></p>`+mt(vu,pick('by_asset',['riesgo','tipo','vuln_id','nombre','descripcion','remediacion','endpoint','prioridad','cvss','epss','kev'])),vu.length,worstOf(vu),true);\n h+=sec('Hallazgos por endpoint',mt(fi,pick('findings',['endpoint','riesgo','fuente','hallazgo','descripcion','cves','detalle'])),fi.length,worstOf(fi),false);\n h+=sec('CVE por endpoint',mt(cv,pick('cves',['prioridad','cve','nombre','endpoint','cvss','epss','kev','origen','confianza','descripcion'])),new Set(cv.map(r=>r.cve)).size,worstOf(cv,'prioridad'),true);\n h+=sec('Certificados servidos',mt(ce,pick('certs',['endpoint','sujeto','tipo_clave','bits','firma','no_despues','dias_restantes','vuln_cuantica','riesgo'])),ce.length,worstOf(ce),false);\n h+=sec('Certificate Transparency (crt.sh)',mt(ct,pick('crtsh',['crt_id','estado','common_name','san','issuer','not_before','not_after','key_type','key_bits','riesgo'])),ct.length,worstOf(ct),false);\n document.getElementById('dmain').innerHTML=h;if(push)history.replaceState(null,'','#asset='+encodeURIComponent(a));window.scrollTo({top:0});}\nfunction renderSide(){const q=(document.getElementById('sq')||{}).value?.toLowerCase()||'';let h='';\n for(const a of D.tables.assets){if(G.asset&&a.activo!==G.asset)continue;\n  let eps=list(a.endpoint).map(id=>D.eps[id]).filter(Boolean).filter(e=>(!G.ep||e.id===G.ep)&&(G.risk<0||!e.worst||rord(e.worst)>=G.risk));\n  const am=(a.activo+' '+a.tipo).toLowerCase().includes(q);\n  if(q&&!am)eps=eps.filter(e=>[e.id,e.service,e.product,e.version,e.ip,e.hostname].join(' ').toLowerCase().includes(q));\n  if(q&&!am&&!eps.length)continue;if((G.ep||G.risk>=0)&&!eps.length)continue;\n  h+=`<div class=\"ai ${CUR&&CUR.type==='asset'&&CUR.id===a.activo?'sel':''}\" data-asset=\"${esc(a.activo)}\"><span>${esc(a.activo)}</span><span>${a.peor_riesgo?badge(a.peor_riesgo):'<span class=\"mut\">—</span>'}</span></div>`;\n  for(const e of eps)h+=`<div class=\"ei ${CUR&&CUR.type==='ep'&&CUR.id===e.id?'sel':''}\" data-ep=\"${esc(e.id)}\"><span>${esc(e.id)}<span class=\"s\">${esc([e.service,e.product].filter(Boolean).join(' · '))}${e.level!==null&&e.level!==undefined?' · N'+e.level:''}</span></span><span>${e.worst?badge(e.worst):''}</span></div>`;}\n document.getElementById('slist').innerHTML=h||'<div class=\"empty\">Sin activos con los filtros actuales</div>';}\n\n\n/* ---------- vistas Por activo / Por vulnerabilidad ---------- */\nconst VS={asset:{f:{},sort:'peor_riesgo',dir:-1,open:new Set(),limit:150},vuln:{f:{},sort:'riesgo',dir:-1,open:new Set(),limit:150}};\nconst VF0=()=>({q:'',asset:'',vuln:'',risk:-1,tipo:'',kev:false});VS.asset.f=VF0();VS.vuln.f=VF0();\nconst VSEC={asset:'s-byasset',vuln:'s-byvuln'};\nfunction vPairs(f){return D.tables.by_asset.filter(r=>passG(r,D.cols.by_asset)\n &&(!f.asset||r.activo===f.asset)&&(!f.vuln||r.vuln_id===f.vuln)&&(f.risk<0||(r.riesgo&&rord(r.riesgo)>=f.risk))\n &&(!f.tipo||r.tipo===f.tipo)&&(!f.kev||r.kev==='Sí')&&(!f.q||txt(r).includes(f.q)));}\nconst VCOLS={\n asset:[['','',null],['Activo','activo',g=>g.key],['Tipo','tipo',g=>g.f.tipo_activo],['Endpoints','ep',g=>+g.f.n_endpoints_activo||0],\n  ['Peor riesgo','peor_riesgo',g=>rord(g.f.peor_riesgo)],['Peor nivel PQC','nivel',g=>g.f.nivel_min||'9'],['Vulnerabilidades','n',g=>g.rows.length],\n  ['CVE','cve',g=>g.rows.filter(r=>r.tipo==='CVE').length],['Configuración','cfg',g=>g.rows.filter(r=>r.tipo!=='CVE').length],\n  ['CVE en KEV','kev',g=>g.rows.filter(r=>r.kev==='Sí').length],['EPSS máx.','epss',g=>Math.max(-1,...g.rows.map(r=>r.epss??-1))],\n  ['Vulnerabilidad más grave','top',g=>g.top?rord(g.top.riesgo):-1]],\n vuln:[['','',null],['Riesgo','riesgo',g=>rord(g.f.riesgo)],['Tipo','tipo',g=>g.f.tipo],['CVE / ID','id',g=>g.key],['Vulnerabilidad','nombre',g=>g.f.nombre],\n  ['Activos','na',g=>new Set(g.rows.map(r=>r.activo)).size],['Endpoints','ne',g=>new Set(g.rows.flatMap(r=>list(r.endpoint))).size],\n  ['Prioridad','prioridad',g=>g.f.prioridad?rord(g.f.prioridad):-1],['CVSS','cvss',g=>g.f.cvss??-1],['EPSS','epss',g=>g.f.epss??-1],\n  ['CISA KEV','kev',g=>g.f.kev==='Sí'?1:0],['Activos afectados','acts',g=>g.rows.map(r=>r.activo).join(' ')]]};\nfunction vGroups(kind){const st=VS[kind],m=new Map();\n for(const r of vPairs(st.f)){const k=kind==='asset'?r.activo:r.vuln_id;if(!k)continue;\n  if(!m.has(k))m.set(k,{key:k,f:r,rows:[]});if(r.vuln_id)m.get(k).rows.push(r);}\n const gs=[...m.values()];gs.forEach(g=>{g.top=g.rows.reduce((a,r)=>!a||rord(r.riesgo)>rord(a.riesgo)?r:a,null);});\n const col=VCOLS[kind].find(c=>c[1]===st.sort)||VCOLS[kind][1];\n gs.sort((a,b)=>cmp(col[2](a),col[2](b))*st.dir||String(a.key).localeCompare(String(b.key),'es',{numeric:true}));return gs;}\nfunction vRow(kind,g){const f=g.f,o=VS[kind].open.has(g.key),n=VCOLS[kind].length;\n const cells=kind==='asset'?[`<a class=\"lnk\" data-asset=\"${esc(g.key)}\" title=\"Abrir ficha\">${esc(g.key)}</a>`,esc(f.tipo_activo),esc(f.n_endpoints_activo),badge(f.peor_riesgo),lvBadge(f.nivel_min),\n   `<b>${g.rows.length}</b>`,g.rows.filter(r=>r.tipo==='CVE').length,g.rows.filter(r=>r.tipo!=='CVE').length,g.rows.filter(r=>r.kev==='Sí').length,\n   (()=>{const e=Math.max(-1,...g.rows.map(r=>r.epss??-1));return e<0?'':e.toFixed(4);})(),g.top?badge(g.top.riesgo)+' '+esc(g.top.nombre||g.top.vuln_id):'<span class=\"mut\">'+esc(f.nombre)+'</span>']\n  :[badge(f.riesgo),esc(f.tipo),f.tipo==='CVE'?`<a href=\"https://nvd.nist.gov/vuln/detail/${esc(g.key)}\" target=\"_blank\" rel=\"noopener\">${esc(g.key)}</a>`:esc(g.key),esc(f.nombre),\n   `<b>${new Set(g.rows.map(r=>r.activo)).size}</b>`,new Set(g.rows.flatMap(r=>list(r.endpoint))).size,badge(f.prioridad),f.cvss??'',f.epss==null?'':f.epss.toFixed(4),esc(f.kev),\n   [...new Set(g.rows.map(r=>r.activo))].slice(0,4).map(a=>`<a class=\"lnk\" data-asset=\"${esc(a)}\">${esc(a)}</a>`).join(', ')+(new Set(g.rows.map(r=>r.activo)).size>4?' …':'')];\n return `<tr class=\"grp${o?' op':''}\" data-g=\"${esc(g.key)}\"><td class=\"tg\">${o?'▾':'▸'}</td>${cells.map(c=>`<td>${c}</td>`).join('')}</tr>\n <tr class=\"gd\"${o?'':' style=\"display:none\"'}><td colspan=\"${n}\">${o?vDetail(kind,g):''}</td></tr>`;}\nfunction vDetail(kind,g){const f=g.f;\n if(kind==='asset')return `<div class=\"gdin\"><p><a class=\"lnk\" data-asset=\"${esc(g.key)}\">Abrir la ficha completa del activo</a></p>`+\n  (g.rows.length?mt(g.rows,pick('by_asset',['riesgo','tipo','vuln_id','nombre','endpoint','servicios','prioridad','cvss','epss','percentil','kev','kev_limite','cwe','n_activos','descripcion','remediacion','evidencia'])):'<div class=\"empty\">Sin vulnerabilidades con los filtros actuales</div>')+'</div>';\n return `<div class=\"gdin\">${kv([['Descripción',f.descripcion],['Remediación',f.remediacion],['CVSS',f.cvss==null?'':f.cvss+' '+(f.severidad||'')],['EPSS / percentil',f.epss==null?'':f.epss.toFixed(4)+' / '+(f.percentil*100).toFixed(1)+'%'],\n  ['CISA KEV',f.kev+(f.kev_limite?' · límite '+f.kev_limite:'')],['Uso en ransomware',f.ransomware],['CWE',f.cwe],['Confianza de la detección',f.confianza],\n  ['Descripción NVD (oficial)',f.descripcion_nvd&&f.descripcion_nvd!==f.descripcion?f.descripcion_nvd:'']])}\n  <h4>Activos afectados (${new Set(g.rows.map(r=>r.activo)).size})</h4>`+mt(g.rows,pick('by_vuln',['activo','peor_riesgo','nivel_min','endpoint','servicios','evidencia']))+'</div>';}\nfunction renderView(kind){const st=VS[kind],sec=document.getElementById(VSEC[kind]);if(!sec)return;\n const gs=vGroups(kind);st.groups=new Map(gs.map(g=>[g.key,g]));\n sec.querySelector('thead').innerHTML='<tr>'+VCOLS[kind].map(([l,k])=>k?`<th class=\"s ${st.sort===k?(st.dir>0?'asc':'desc'):''}\" data-sk=\"${k}\">${esc(l)}</th>`:'<th></th>').join('')+'</tr>';\n sec.querySelector('tbody').innerHTML=gs.slice(0,st.limit).map(g=>vRow(kind,g)).join('')+\n  (gs.length>st.limit?`<tr><td colspan=\"${VCOLS[kind].length}\"><button class=\"btn\" data-va=\"more\">Mostrar ${Math.min(150,gs.length-st.limit)} más (${gs.length-st.limit} restantes)</button></td></tr>`:'')+\n  (gs.length?'':`<tr><td colspan=\"${VCOLS[kind].length}\" class=\"empty\">Sin resultados con los filtros actuales</td></tr>`);\n const rel=gs.reduce((a,g)=>a+g.rows.length,0),other=new Set(gs.flatMap(g=>g.rows.map(r=>kind==='asset'?r.vuln_id:r.activo))).size;\n sec.querySelector('.vcnt').textContent=kind==='asset'?`${gs.length} activos · ${other} vulnerabilidades distintas · ${rel} relaciones activo–vulnerabilidad`\n  :`${gs.length} vulnerabilidades · ${other} activos afectados · ${rel} relaciones activo–vulnerabilidad`;\n const nb=document.querySelector(`nav button[data-t=\"${VSEC[kind]}\"] small`);if(nb)nb.textContent=`(${gs.length})`;}\nfunction viewBar(kind){return `<div class=\"bar vb\"><b>${kind==='asset'?'Vista por activo':'Vista por vulnerabilidad'}</b>\n <input data-vf=\"q\" placeholder=\"Buscar texto…\" style=\"width:200px\">\n <select data-vf=\"asset\"><option value=\"\">Todos los activos</option>${D.tables.assets.map(a=>`<option>${esc(a.activo)}</option>`).join('')}</select>\n <select data-vf=\"vuln\" style=\"max-width:300px\"><option value=\"\">Todas las vulnerabilidades</option>${D.tables.vulns.map(v=>`<option value=\"${esc(v.id)}\">${esc(v.id)}${v.nombre&&v.nombre!==v.id?' · '+esc(v.nombre):''}</option>`).join('')}</select>\n <select data-vf=\"risk\"><option value=\"-1\">Cualquier riesgo</option><option value=\"5\">Crítico</option><option value=\"4\">Alto o superior</option><option value=\"3\">Medio o superior</option><option value=\"2\">Bajo o superior</option></select>\n <select data-vf=\"tipo\"><option value=\"\">CVE y configuración</option><option>CVE</option><option>Configuración</option></select>\n <label class=\"mut\"><input type=\"checkbox\" data-vf=\"kev\"> Sólo CISA KEV</label></div>\n <div class=\"bar\"><span class=\"mut vcnt\"></span><button class=\"btn\" data-va=\"exp\">Expandir todo</button><button class=\"btn\" data-va=\"col\">Contraer todo</button>\n <button class=\"btn\" data-va=\"csv\">Exportar CSV (vista filtrada)</button><button class=\"btn\" data-va=\"clr\">Limpiar filtros</button>\n <span class=\"mut\">Clic en una fila para desplegarla · clic en una cabecera para ordenar</span></div>\n <div class=\"wrap vwrap\"><table class=\"vt\"><thead></thead><tbody></tbody></table></div>`;}\nfunction syncVF(kind){const sec=document.getElementById(VSEC[kind]),f=VS[kind].f;\n sec.querySelectorAll('[data-vf]').forEach(el=>{const k=el.dataset.vf;if(el.type==='checkbox')el.checked=f[k];else el.value=k==='risk'?String(f[k]):f[k];});}\nfunction initView(kind){const st=VS[kind],sec=document.getElementById(VSEC[kind]);sec.innerHTML=viewBar(kind);\n sec.querySelectorAll('[data-vf]').forEach(el=>el.addEventListener(el.tagName==='INPUT'&&el.type!=='checkbox'?'input':'change',()=>{\n  const k=el.dataset.vf;st.f[k]=el.type==='checkbox'?el.checked:(k==='risk'?+el.value:(k==='q'?el.value.toLowerCase().trim():el.value));st.limit=150;renderView(kind);}));\n sec.addEventListener('click',ev=>{const b=ev.target.closest('[data-va]');\n  if(b){const a=b.dataset.va;if(a==='exp')(st.groups||new Map()).forEach((g,k)=>st.open.add(k));if(a==='col')st.open.clear();if(a==='more')st.limit+=150;\n   if(a==='clr'){st.f=VF0();syncVF(kind);}if(a==='csv'){vCsv(kind);return;}renderView(kind);return;}\n  const th=ev.target.closest('th[data-sk]');if(th){const k=th.dataset.sk;if(st.sort===k)st.dir*=-1;else{st.sort=k;st.dir=['activo','id','nombre','tipo','acts','nivel'].includes(k)?1:-1;}renderView(kind);return;}\n  if(ev.target.closest('a,input,select,.gd'))return;const tr=ev.target.closest('tr.grp');if(!tr)return;\n  const k=tr.dataset.g,open=!st.open.has(k);open?st.open.add(k):st.open.delete(k);const d=tr.nextElementSibling;\n  tr.classList.toggle('op',open);tr.querySelector('.tg').textContent=open?'▾':'▸';d.style.display=open?'':'none';\n  if(open&&!d.firstElementChild.innerHTML)d.firstElementChild.innerHTML=vDetail(kind,st.groups.get(k));});\n syncVF(kind);renderView(kind);}\nfunction vCsv(kind){const cols=D.cols[kind==='asset'?'by_asset':'by_vuln'],gs=vGroups(kind);\n const rows=gs.flatMap(g=>kind==='asset'&&!g.rows.length?[g.f]:g.rows);const q=v=>{v=String(v??'');return /[\",;\\n]/.test(v)?'\"'+v.replace(/\"/g,'\"\"')+'\"':v;};\n const out=[cols.map(c=>q(c[1])).join(';')].concat(rows.map(r=>cols.map(([k])=>q(r[k])).join(';')));\n const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['\ufeff'+out.join('\\n')],{type:'text/csv;charset=utf-8'}));\n a.download=`${D.meta.stamp}_por_${kind==='asset'?'activo':'vulnerabilidad'}.csv`;a.click();}\nfunction openVuln(id){const st=VS.vuln;st.f=VF0();st.f.vuln=id;st.open.add(id);tab('s-byvuln');syncVF('vuln');renderView('vuln');window.scrollTo({top:document.getElementById('s-byvuln').offsetTop-130});}\nfunction openAssetView(a){const st=VS.asset;st.f=VF0();st.f.asset=a;st.open.add(a);tab('s-byasset');syncVF('asset');renderView('asset');}\n\n/* ---------- navegación y eventos ---------- */\nfunction tab(id){document.querySelectorAll('section').forEach(s=>s.classList.toggle('on',s.id===id));\n document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.t===id));}\ndocument.addEventListener('click',ev=>{const vl=ev.target.closest('[data-vuln]');if(vl){ev.preventDefault();openVuln(vl.dataset.vuln);return;}\n const e=ev.target.closest('[data-ep]');if(e&&!e.matches('select,option')){ev.preventDefault();openEp(e.dataset.ep);return;}\n const a=ev.target.closest('[data-asset]');if(a){ev.preventDefault();openAsset(a.dataset.asset);return;}\n const th=ev.target.closest('th.ms');if(th){const t=th.closest('table'),i=[...th.parentNode.children].indexOf(th),b=t.tBodies[0],asc=th.dataset.s!=='a';th.dataset.s=asc?'a':'d';\n  const v=r=>{const c=r.cells[i];return c.dataset.v!==undefined?+c.dataset.v:c.textContent.trim();};\n  [...b.rows].sort((x,y)=>cmp(v(x),v(y))*(asc?1:-1)).forEach(r=>b.appendChild(r));}});\ndocument.addEventListener('input',ev=>{const t=ev.target;if(t.classList.contains('mtf')||t.classList.contains('mtr')){const box=t.closest('.mt');\n const q=box.querySelector('.mtf').value.toLowerCase(),r=(box.querySelector('.mtr')||{}).value||'';\n box.querySelectorAll('tbody tr').forEach(tr=>{tr.style.display=(tr.textContent.toLowerCase().includes(q)&&(!r||tr.dataset.r===r))?'':'none';});}});\nfunction topH(){document.documentElement.style.setProperty('--toph',document.querySelector('.top').offsetHeight+'px');}\nwindow.addEventListener('resize',topH);\nfunction init(){topH();document.getElementById('summary').innerHTML='<table class=\"meta\">'+D.meta.summary.map(([k,v])=>`<tr><td><b>${esc(k)}</b></td><td>${esc(v)}</td></tr>`).join('')+'</table>';\n D.meta.tabs.forEach(buildTable);initView('asset');initView('vuln');fillGlobal();kpis();renderSide();\n document.getElementById('g-asset').onchange=e=>setAsset(e.target.value);\n document.getElementById('g-ep').onchange=e=>{G.ep=e.target.value;applyGlobal();if(G.ep&&document.getElementById('s-detail').classList.contains('on'))openEp(G.ep);};\n document.getElementById('g-risk').onchange=e=>{G.risk=+e.target.value;applyGlobal();};\n let tmr;document.getElementById('g-q').oninput=e=>{clearTimeout(tmr);tmr=setTimeout(()=>{G.q=e.target.value.toLowerCase().trim();applyGlobal();},200);};\n document.getElementById('g-clr').onclick=()=>{G.asset='';G.ep='';G.risk=-1;G.q='';document.getElementById('g-risk').value='-1';document.getElementById('g-q').value='';fillGlobal();applyGlobal();};\n document.getElementById('sq').oninput=renderSide;\n const m=/^#(ep|asset)=(.+)$/.exec(location.hash);if(m){const v=decodeURIComponent(m[2]);m[1]==='ep'?openEp(v,false):openAsset(v,false);}\n else{const first=D.tables.assets[0];if(first)openAsset(first.activo,false);tab('s-resumen');}}\ninit();\n"


# ===========================================================================
# CONFIG
# ---------------------------------------------------------------------------
# Constantes de configuración: puertos, scripts NSE, mapas STARTTLS, URLs de las fuentes
# de inteligencia, niveles de riesgo, plazos regulatorios y niveles de preparación PQC.
# ===========================================================================

DEFAULT_PORTS = (
    "21,22,25,110,143,389,443,465,587,636,853,989,990,992,993,994,995,1433,1521,"
    "2083,2087,2096,2222,2376,3269,3306,3389,4443,5061,5222,5223,5269,5432,5671,"
    "5986,6443,6514,6697,7443,8443,8883,9093,9443,10443"
)

NSE_SCRIPTS = [
    # Inventario criptográfico
    "ssl-enum-ciphers",
    "ssl-cert",
    "ssl-dh-params",
    "ssh2-enum-algos",
    "ssh-hostkey",
    "sshv1",
    "rdp-enum-encryption",
    "tls-alpn",
    # Vulnerabilidades criptográficas conocidas
    "ssl-heartbleed",
    "ssl-poodle",
    "ssl-ccs-injection",
    "sslv2",
    "sslv2-drown",
    "tls-ticketbleed",
    "ssl-known-key",
]

STARTTLS_SERVICES = {  # servicio nmap -> protocolo STARTTLS
    "smtp": "smtp",
    "submission": "smtp",
    "imap": "imap",
    "pop3": "pop3",
    "ftp": "ftp",
    "ldap": "ldap",
    "xmpp-client": "xmpp",
    "jabber": "xmpp",
    "xmpp": "xmpp",
    "postgresql": "postgres",
    "mysql": "mysql",
    "nntp": "nntp",
    "sieve": "sieve",
    "irc": "irc",
    "lmtp": "lmtp",
}

TESTSSL_STARTTLS = {"smtp", "lmtp", "pop3", "imap", "xmpp", "ldap", "nntp", "postgres", "mysql", "sieve", "irc", "ftp"}

SSLSCAN_STARTTLS = {
    "smtp": "--starttls-smtp",
    "imap": "--starttls-imap",
    "pop3": "--starttls-pop3",
    "ftp": "--starttls-ftp",
    "ldap": "--starttls-ldap",
    "xmpp": "--starttls-xmpp",
    "postgres": "--starttls-psql",
    "mysql": "--starttls-mysql",
    "irc": "--starttls-irc",
}

OPENSSL_STARTTLS = {"smtp", "pop3", "imap", "ftp", "xmpp", "ldap", "postgres", "mysql", "nntp", "sieve", "irc", "lmtp"}

SCHEME_PORTS = {
    "https": 443,
    "http": 80,
    "ldaps": 636,
    "imaps": 993,
    "pop3s": 995,
    "smtps": 465,
    "ftps": 990,
    "ssh": 22,
    "rdp": 3389,
    "wss": 443,
}

PQ_PROBE_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

EPSS_API = "https://api.first.org/data/v1/epss"

CRTSH = "https://crt.sh/"

LIST_SEP = " | "  # separador de listas de activos/endpoints en una celda

RISK_ORDER = {"CRÍTICO": 5, "ALTO": 4, "MEDIO": 3, "BAJO": 2, "INFO": 1, "OK": 0}

SEV_TESTSSL = {"CRITICAL": "CRÍTICO", "HIGH": "ALTO", "MEDIUM": "MEDIO", "LOW": "BAJO"}

SEV_ALL = {**SEV_TESTSSL, "OK": "OK", "INFO": "INFO", "WARN": "INFO", "FATAL": "INFO", "DEBUG": "INFO"}

DL_KEX = "31/12/2030 (EO 14412: intercambio de claves PQC)"

DL_SIG = "31/12/2031 (EO 14412: firmas PQC)"

DL_NOW = "Inmediato"

PQC_LEVELS = {
    0: "0 · Criptografía rota",
    1: "1 · Clásico legado (sin TLS 1.3 / SSH débil)",
    2: "2 · Moderno clásico (vulnerable a HNDL)",
    3: "3 · KEX híbrido post-cuántico",
    4: "4 · Alineado CNSA 2.0 (ML-KEM-1024 + AES-256)",
}


# ===========================================================================
# LOGUTIL
# ---------------------------------------------------------------------------
# Registro de ejecución y barra de progreso.
#
# ``note`` escribe en consola y conserva cada evento para la hoja/pestaña "Log". ``PROGRESS`` dibuja
# una barra con el porcentaje de pruebas completadas; los mensajes de log se escriben por encima de
# la barra sin romperla.
# ===========================================================================

log = logging.getLogger("cryptoscan")

EXEC_LOG: list[dict] = []

EXEC_LOCK = threading.Lock()


class Progress:
    """Barra de progreso por fases ponderadas.

    Cada fase aporta un porcentaje fijo del total y, dentro de ella, avanza con cada prueba
    terminada. Así el porcentaje nunca retrocede aunque el número de pruebas de una fase (p. ej.
    los endpoints TLS) solo se conozca al terminar la anterior. En un terminal se redibuja en una
    sola línea; si la salida no es un terminal, se registra una línea cada 10 %.
    """

    PHASES = [
        ("Descubrimiento (nmap)", 30),
        ("Análisis TLS (testssl, sslscan, ML-KEM)", 40),
        ("Certificate Transparency (crt.sh)", 5),
        ("Análisis criptográfico", 3),
        ("CVE por versión de producto (NVD)", 7),
        ("Enriquecimiento de CVE (NVD, KEV, EPSS)", 10),
        ("Informes", 5),
    ]

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.enabled = False
        self.tty = False
        self.phase = -1
        self.done = 0
        self.total = 0
        self.label = ""
        self.started = time.monotonic()
        self.last_decile = -1
        self.visible = False
        self.status_path = None

    def start(self, enabled: bool = True) -> None:
        """Activa la barra (con dibujo en línea sólo si stderr es un terminal)."""
        self.enabled = enabled
        self.tty = enabled and sys.stderr.isatty()
        self.started = time.monotonic()

    def start_phase(self, index: int, total: int) -> None:
        """Comienza una fase con ``total`` pruebas (0 = la fase se da por completada)."""
        with self.lock:
            self.phase, self.done, self.total, self.label = index, 0, max(0, total), ""
            self._update()

    def add(self, n: int) -> None:
        """Amplía el número de pruebas de la fase en curso (sólo cuando se descubren nuevas)."""
        with self.lock:
            self.total += n
            self._update()

    def advance(self, label: str = "", n: int = 1) -> None:
        """Marca ``n`` pruebas como completadas; ``label`` describe la última."""
        with self.lock:
            self.done = min(self.total, self.done + n) if self.total else self.done
            self.label = label
            self._update()

    def set_status_file(self, path) -> None:
        """Escribe el estado en ``path`` (JSON) en cada avance, para que otra aplicación (p. ej. la
        interfaz web) pueda seguir el escaneo."""
        self.status_path = path
        self.write_status("starting")

    def write_status(self, state: str = "running", **extra) -> None:
        """Vuelca el estado actual al fichero de estado (escritura atómica)."""
        if not self.status_path:
            return
        with self.lock:
            data = {
                "state": state,
                "percent": round(self.percent(), 1),
                "phase_index": self.phase,
                "phase": self.PHASES[self.phase][0] if self.phase >= 0 else "",
                "phases": [{"name": n, "weight": w} for n, w in self.PHASES],
                "done": self.done,
                "total": self.total,
                "label": self.label,
                "elapsed": int(time.monotonic() - self.started),
                "updated": dt.datetime.now().isoformat(timespec="seconds"),
                **extra,
            }
            tmp = f"{self.status_path}.tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(data, fh, ensure_ascii=False, default=str)
                os.replace(tmp, self.status_path)
            except OSError as e:  # el estado es informativo: nunca detiene el escaneo
                log.debug(f"No se pudo escribir el estado: {e}")

    def percent(self) -> float:
        if self.phase < 0:
            return 0.0
        prev = sum(w for _, w in self.PHASES[: self.phase])
        weight = self.PHASES[self.phase][1]
        frac = self.done / self.total if self.total else 1.0
        return min(100.0, prev + weight * frac)

    def finish(self, message: str = "") -> None:
        """Lleva la barra al 100 % (o la deja donde esté si se interrumpió) y libera la línea."""
        with self.lock:
            if not self.enabled:
                return
            if not message:
                self.phase, self.done, self.total = len(self.PHASES) - 1, 1, 1
            self.label = message
            self._update()
            if self.tty and self.visible:
                sys.stderr.write("\n")
                sys.stderr.flush()
            self.visible = False
            self.enabled = False

    # -- dibujo ------------------------------------------------------------------------------
    def clear(self) -> None:
        """Borra la barra para escribir un mensaje encima."""
        if self.tty and self.visible:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()

    def redraw(self) -> None:
        if self.tty and self.enabled:
            self._draw()

    def _line(self) -> str:
        pct = self.percent()
        width = 28
        full = int(width * pct / 100)
        bar = "█" * full + "░" * (width - full)
        el = int(time.monotonic() - self.started)
        name = self.PHASES[self.phase][0] if self.phase >= 0 else ""
        count = f"{self.done}/{self.total}" if self.total else "—"
        line = (
            f"[{bar}] {pct:5.1f}% │ fase {self.phase + 1}/{len(self.PHASES)}: {name} │ {count} │ "
            f"{el // 3600:02d}:{el % 3600 // 60:02d}:{el % 60:02d}"
        )
        if self.label:
            line += f" │ {self.label}"
        return line

    def _draw(self) -> None:
        cols = shutil.get_terminal_size((120, 20)).columns
        line = self._line()
        if len(line) > cols - 1:
            line = line[: cols - 2] + "…"
        sys.stderr.write("\r\033[K" + line)
        sys.stderr.flush()
        self.visible = True

    def _update(self) -> None:
        if self.status_path:  # un avance por prueba terminada: pocas escrituras, siempre al día
            self.write_status()
        if not self.enabled:
            return
        if self.tty:
            self._draw()
            return
        decile = int(self.percent() // 10)
        if decile > self.last_decile:
            self.last_decile = decile
            log.info(f"[progreso] {self._line()}")


PROGRESS = Progress()


def note(level: str, phase: str, msg: str) -> None:
    """Registra en consola y en la hoja de log del informe (por encima de la barra de progreso)."""
    method = getattr(log, level.lower() if level != "WARN" else "warning")
    with PROGRESS.lock:
        shown = log.isEnabledFor(getattr(logging, level if level != "WARN" else "WARNING", logging.INFO))
        if shown:
            PROGRESS.clear()
        method(f"[{phase}] {msg}")
        if shown:
            PROGRESS.redraw()
    with EXEC_LOCK:
        EXEC_LOG.append({"hora": dt.datetime.now().strftime("%H:%M:%S"), "nivel": level, "fase": phase, "mensaje": msg})


# ===========================================================================
# ASSETS
# ---------------------------------------------------------------------------
# Lectura del fichero de activos (IP, IPv6, CIDR, hostname, host:puerto, [ipv6]:puerto o URL).
# ===========================================================================


def is_ip(s: str) -> bool:
    """Indica si la cadena es una dirección IPv4/IPv6."""
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def parse_asset_line(raw: str) -> dict | None:
    """Interpreta una línea del fichero de activos.

    Devuelve ``None`` si la línea está vacía o es un comentario, ``{"error": ...}`` si no es válida
    y, si lo es, un dict {raw, host, kind, ports, ipv6} con ``kind`` = dns | ip | cidr.
    """
    line = raw.split("#", 1)[0].strip()
    if not line:
        return None
    host, ports = line, []
    if "://" in line:
        u = urlparse(line)
        host = u.hostname or ""
        try:
            p = u.port or SCHEME_PORTS.get(u.scheme.lower())
        except ValueError:
            return {"error": "puerto no válido en la URL"}
        ports = [p] if p else []
    elif line.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", line)
        if m:
            host, ports = m.group(1), [int(m.group(2))] if m.group(2) else []
    elif line.count(":") == 1 and "/" not in line:
        host, p = line.split(":")
        if p.isdigit():
            ports = [int(p)]
    if any(not 0 < p < 65536 for p in ports):
        return {"error": "puerto fuera de rango (1-65535)"}
    host = host.strip().rstrip(".")
    try:
        if "/" in host:
            ipaddress.ip_network(host, strict=False)
            kind = "cidr"
        elif is_ip(host):
            kind = "ip"
        elif re.match(r"^(?=.{1,253}$)([a-zA-Z0-9_-]{1,63}\.)*[a-zA-Z0-9_-]{1,63}$", host):
            kind = "dns"
        else:
            raise ValueError
    except ValueError:
        return {"error": "formato no reconocido (IP, CIDR, nombre DNS, host:puerto o URL)"}
    return {"raw": line, "host": host, "kind": kind, "ports": ports, "ipv6": ":" in host and kind != "dns"}


def parse_assets(path: Path) -> list[dict]:
    """Lee el fichero de activos. Admite IP, IPv6, CIDR, hostname, host:puerto, [ipv6]:puerto y URL;
    '#' inicia un comentario. Se descartan las líneas no válidas (con aviso) y los duplicados."""
    assets, seen = [], set()
    for n, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        a = parse_asset_line(raw)
        if a is None:
            continue
        if "error" in a:
            note("WARN", "activos", f"Línea {n} ignorada ({a['error']}): {raw!r}")
            continue
        key = (a["host"].lower(), tuple(a["ports"]))
        if key in seen:
            continue
        seen.add(key)
        assets.append(a)
    return assets


# ===========================================================================
# TOOLS
# ---------------------------------------------------------------------------
# Ejecución de herramientas externas y detección de las disponibles (nmap, testssl.sh, sslscan, openssl).
# ===========================================================================

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def run(cmd: list[str], timeout: int, phase: str, stdin_text: str | None = None) -> tuple[int, str]:
    """Ejecuta un comando con timeout y devuelve (código de salida, stdout+stderr sin colores ANSI)."""
    note("DEBUG", phase, "$ " + " ".join(shlex.quote(c) for c in cmd))
    try:
        p = subprocess.run(cmd, input=stdin_text, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.returncode, ANSI.sub("", (p.stdout or "") + (p.stderr or ""))
    except subprocess.TimeoutExpired:
        note("WARN", phase, f"Timeout ({timeout}s): {cmd[0]} {cmd[-1]}")
        return -1, "timeout"
    except FileNotFoundError:
        return -2, "no encontrado"


def cpu_cores() -> int:
    """Núcleos disponibles para este proceso (respeta los límites de contenedores y de afinidad)."""
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):  # macOS / Windows
        return max(1, os.cpu_count() or 1)


def resolve_parallelism(args) -> dict:
    """Ajusta el paralelismo a los núcleos disponibles cuando no se indica en la línea de comandos.

    Medido en laboratorio: nmap pasa casi todo el tiempo esperando respuestas (~0,02 núcleos por
    proceso), así que admite muchos procesos simultáneos (con cientos de activos es la diferencia
    entre minutos y horas); cada testssl.sh consume ~0,6 núcleos de media, y en pruebas 3 procesos por
    núcleo seguían mejorando el rendimiento (30 s frente a 39 s por endpoint con 2 núcleos). Los valores
    explícitos (-w, --tls-workers) siempre prevalecen.
    """
    cores = cpu_cores()
    if not args.workers:
        args.workers = min(32, max(8, 8 * cores))
    if not args.tls_workers:
        args.tls_workers = min(48, max(3, 3 * cores))
    return {"cores": cores, "nmap": args.workers, "tls": args.tls_workers, "per_host": args.max_per_host}


def detect_tools(args) -> dict:
    """Localiza nmap (obligatorio), testssl.sh, sslscan y openssl, y registra sus versiones."""
    tools = {}
    tools["nmap"] = shutil.which("nmap")
    tools["sslscan"] = None if args.skip_sslscan else shutil.which("sslscan")
    ts = args.testssl_path or shutil.which("testssl.sh") or shutil.which("testssl")
    for cand in ("/opt/testssl/testssl.sh", "/usr/local/bin/testssl.sh", str(Path.home() / "testssl.sh/testssl.sh")):
        if not ts and Path(cand).is_file():
            ts = cand
    tools["testssl"] = None if args.skip_testssl else ts
    ossl = args.openssl or shutil.which("openssl")
    tools["openssl"] = ossl
    tools["openssl_pq"] = False
    versions = {}
    if tools["nmap"]:
        versions["nmap"] = run([tools["nmap"], "--version"], 30, "init")[1].splitlines()[0]
    if tools["sslscan"]:
        out = run([tools["sslscan"], "--version"], 30, "init")[1]
        versions["sslscan"] = " ".join(out.split()[:1])
    if tools["testssl"]:
        try:
            m = re.search(r'VERSION="([^"]+)"', Path(tools["testssl"]).read_text(errors="ignore"))
            versions["testssl.sh"] = m.group(1) if m else "?"
        except OSError:
            versions["testssl.sh"] = "?"
    if ossl:
        v = run([ossl, "version"], 30, "init")[1].strip()
        versions["openssl"] = v.splitlines()[0] if v else "?"
        m = re.search(r"OpenSSL (\d+)\.(\d+)", v)
        if m and (int(m.group(1)), int(m.group(2))) >= (3, 5) and not args.skip_pqc_probe:
            tools["openssl_pq"] = True
    tools["versions"] = versions
    if not tools["nmap"]:
        sys.exit("nmap no está instalado: es obligatorio (apt install nmap / brew install nmap).")
    for t in ("testssl", "sslscan"):
        if not tools[t] and not getattr(args, f"skip_{t}"):
            note("WARN", "init", f"{t} no encontrado: se omitirá (instálelo o use --{t}-path).")
    if not tools["openssl_pq"] and not args.skip_pqc_probe:
        note(
            "INFO",
            "init",
            "OpenSSL < 3.5: se omite la sonda directa ML-KEM (testssl.sh 3.3+ sigue informando FS_KEMs).",
        )
    return tools


# ===========================================================================
# CLASSIFY
# ---------------------------------------------------------------------------
# Motor de clasificación criptográfica.
#
# Asigna a cada protocolo, suite, grupo de intercambio, clave, firma o algoritmo SSH un nivel
# de riesgo, si es vulnerable a un ordenador cuántico, si cumple CNSA 2.0, una recomendación y
# un plazo (aviso NSA PP-26-4956, CNSA 2.0, NIST IR 8547, EO 14412).
# ===========================================================================


def worst(*risks: str) -> str:
    """Devuelve el riesgo más alto de los indicados (CRÍTICO > ALTO > MEDIO > BAJO > INFO > OK)."""
    risks = [r for r in risks if r]
    return max(risks, key=lambda r: RISK_ORDER.get(r, -1)) if risks else "OK"


def C(riesgo, clasif, qv, cnsa, reco, plazo=""):
    """Construye el resultado de una clasificación."""
    return {
        "riesgo": riesgo,
        "clasificacion": clasif,
        "vuln_cuantica": qv,
        "cnsa2": cnsa,
        "recomendacion": reco,
        "plazo": plazo,
    }


def norm_proto(p: str) -> str | None:
    """Normaliza el nombre de un protocolo (SSLv3, TLS1_1, TLSv1.2...) a la forma 'TLSv1.x'."""
    s = p.strip().upper().replace(" ", "").replace("_", ".")
    table = {
        "SSLV2": "SSLv2",
        "SSL2": "SSLv2",
        "SSLV3": "SSLv3",
        "SSL3": "SSLv3",
        "TLSV1": "TLSv1.0",
        "TLS1": "TLSv1.0",
        "TLSV1.0": "TLSv1.0",
        "TLS1.0": "TLSv1.0",
        "TLSV1.1": "TLSv1.1",
        "TLS1.1": "TLSv1.1",
        "TLSV1.2": "TLSv1.2",
        "TLS1.2": "TLSv1.2",
        "TLSV1.3": "TLSv1.3",
        "TLS1.3": "TLSv1.3",
    }
    return table.get(s)


def classify_protocol(p: str) -> dict:
    """Clasifica una versión de protocolo SSL/TLS."""
    if p == "SSLv2":
        return C("CRÍTICO", "Protocolo roto (DROWN)", "N/A", "No", "Deshabilitar SSLv2", DL_NOW)
    if p == "SSLv3":
        return C("CRÍTICO", "Protocolo roto (POODLE)", "N/A", "No", "Deshabilitar SSLv3", DL_NOW)
    if p in ("TLSv1.0", "TLSv1.1"):
        return C("ALTO", "Protocolo obsoleto (RFC 8996)", "N/A", "No", f"Deshabilitar {p}; mínimo TLS 1.2", DL_NOW)
    if p == "TLSv1.2":
        return C(
            "BAJO",
            "Aceptable; no admite KEX híbrido ML-KEM",
            "N/A",
            "No",
            "Mantener sólo por compatibilidad; priorizar TLS 1.3",
            DL_KEX,
        )
    return C("OK", "Recomendado (necesario para ML-KEM híbrido)", "N/A", "Sí", "—")


def suite_props(name: str) -> dict:
    """Descompone una suite (nombre IANA u OpenSSL) en intercambio, autenticación, cifrado, modo y MAC."""
    u = name.upper().replace("-", "_")
    tls13 = u in {
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_CCM_SHA256",
        "TLS_AES_128_CCM_8_SHA256",
        "TLS_SHA256_SHA256",
        "TLS_SHA384_SHA384",
    }
    anon = "_ANON_" in u or u.startswith(("ADH_", "AECDH_"))
    export = "EXPORT" in u or u.startswith("EXP") or "_EXP_" in u
    null = u.startswith("NULL") or "_NULL_" in u or u.endswith("_NULL") or "WITH_NULL" in u
    if tls13:
        kex = "TLS1.3"
    elif "ECDHE" in u:
        kex = "ECDHE"
    elif "DHE" in u or u.startswith("EDH"):
        kex = "DHE"
    elif u.startswith("AECDH") or "ECDH_" in u:
        kex = "ECDH"
    elif u.startswith("ADH") or "DH_" in u:
        kex = "DH"
    elif "PSK" in u:
        kex = "PSK"
    elif "SRP" in u:
        kex = "SRP"
    else:
        kex = "RSA"
    auth = "ECDSA" if "ECDSA" in u else "DSS" if "DSS" in u else "anon" if anon else "-" if tls13 else "RSA"
    if "RC4" in u:
        enc = "RC4"
    elif "3DES" in u or "DES_CBC3" in u or "DES_EDE" in u:
        enc = "3DES"
    elif "DES" in u:
        enc = "DES"
    elif "RC2" in u:
        enc = "RC2"
    elif "IDEA" in u:
        enc = "IDEA"
    elif "SEED" in u:
        enc = "SEED"
    elif "CHACHA20" in u:
        enc = "CHACHA20"
    elif re.search(r"AES_?256", u):
        enc = "AES256"
    elif re.search(r"AES_?128", u):
        enc = "AES128"
    elif "CAMELLIA" in u:
        enc = "CAMELLIA256" if "256" in u else "CAMELLIA128"
    elif "ARIA" in u:
        enc = "ARIA256" if "256" in u else "ARIA128"
    elif null:
        enc = "NULL"
    else:
        enc = "?"
    mode = (
        "AEAD" if any(t in u for t in ("GCM", "CCM", "POLY1305")) else ("STREAM" if enc in ("RC4", "NULL") else "CBC")
    )
    if u.endswith("MD5"):
        mac = "MD5"
    elif u.endswith("SHA384"):
        mac = "SHA384"
    elif u.endswith("SHA256"):
        mac = "SHA256"
    elif u.endswith("SHA") or u.endswith("_SHA1"):
        mac = "SHA1"
    else:
        mac = "AEAD" if mode == "AEAD" else "?"
    canon = "|".join([kex, auth, enc, mode, mac, "EXP" if export else "", "NULL" if null else ""])
    return {
        "tls13": tls13,
        "anon": anon,
        "export": export,
        "null": null,
        "kex": kex,
        "auth": auth,
        "enc": enc,
        "mode": mode,
        "mac": mac,
        "canon": canon,
    }


def classify_suite(name: str) -> dict:
    """Clasifica una suite de cifrado TLS."""
    p = suite_props(name)
    reasons, risk = [], "OK"

    def bump(r, why):
        nonlocal risk
        risk = worst(risk, r)
        reasons.append(why)

    if p["null"]:
        bump("CRÍTICO", "sin cifrado (NULL)")
    if p["export"]:
        bump("CRÍTICO", "EXPORT (FREAK/Logjam)")
    if p["anon"]:
        bump("CRÍTICO", "sin autenticación (anon, MitM)")
    if p["enc"] in ("RC4", "DES", "RC2"):
        bump("CRÍTICO", f"cifrado roto {p['enc']}")
    if p["mac"] == "MD5":
        bump("CRÍTICO", "MAC MD5")
    if p["enc"] in ("3DES", "IDEA", "SEED"):
        bump("ALTO", f"bloque de 64 bits/obsoleto {p['enc']} (SWEET32)")
    if p["kex"] == "RSA":
        bump("ALTO", "intercambio RSA estático: sin PFS (tráfico grabado descifrable)")
    if p["kex"] in ("DH", "ECDH") and not p["anon"]:
        bump("ALTO", "DH/ECDH estático: sin PFS")
    if p["mode"] == "CBC" and p["enc"] not in ("?",):
        bump("MEDIO", "modo CBC (Lucky13 / padding oracle)")
    if p["kex"] in ("ECDHE", "DHE", "RSA", "DH", "ECDH"):
        bump("MEDIO", "KEX clásico TLS 1.2: vulnerable a 'harvest now, decrypt later'")
    if p["enc"] in ("AES128", "CHACHA20", "CAMELLIA128", "ARIA128", "CAMELLIA256", "ARIA256"):
        bump("BAJO", f"{p['enc']} no aprobado CNSA 2.0 (exige AES-256)")
    if p["mac"] == "SHA256" and p["enc"] == "AES256":
        bump("BAJO", "SHA-256 (CNSA 2.0 exige SHA-384)")
    cnsa = (
        "Sí"
        if (
            p["enc"] == "AES256"
            and p["mode"] == "AEAD"
            and p["mac"] in ("SHA384", "AEAD")
            and p["tls13"]
            and name.upper().endswith("SHA384")
        )
        else "No"
    )
    if p["tls13"]:
        qv = "Según grupo KEX"
    elif p["kex"] in ("PSK",):
        qv = "No"
    else:
        qv = "Sí"
    reco = {
        "CRÍTICO": "Eliminar la suite inmediatamente",
        "ALTO": "Eliminar la suite; usar sólo ECDHE/DHE con AEAD",
        "MEDIO": "Priorizar TLS 1.3 con ML-KEM híbrido; retirar CBC",
        "BAJO": "Preferir TLS_AES_256_GCM_SHA384 (CNSA 2.0)",
        "OK": "—",
    }[risk]
    plazo = DL_NOW if RISK_ORDER[risk] >= 4 else DL_KEX if qv == "Sí" else ""
    return C(risk, "; ".join(reasons) or "Suite robusta", qv, cnsa, reco, plazo)


def norm_group(g: str) -> str:
    """Normaliza el nombre de un grupo de intercambio (curva, ffdhe o KEM híbrido)."""
    s = re.sub(r"\s*\(.*?\)", "", g.strip())
    k = s.lower().replace("-", "").replace("_", "").replace(" ", "")
    mapping = {
        "prime256v1": "secp256r1",
        "secp256r1": "secp256r1",
        "p256": "secp256r1",
        "nistp256": "secp256r1",
        "secp384r1": "secp384r1",
        "p384": "secp384r1",
        "nistp384": "secp384r1",
        "secp521r1": "secp521r1",
        "p521": "secp521r1",
        "nistp521": "secp521r1",
        "x25519": "x25519",
        "ecdhx25519": "x25519",
        "x448": "x448",
        "ecdhx448": "x448",
        "x25519mlkem768": "X25519MLKEM768",
        "secp256r1mlkem768": "SecP256r1MLKEM768",
        "secp384r1mlkem1024": "SecP384r1MLKEM1024",
        "mlkem512": "MLKEM512",
        "mlkem768": "MLKEM768",
        "mlkem1024": "MLKEM1024",
        "x25519kyber768draft00": "X25519Kyber768Draft00",
        "x25519kyber768": "X25519Kyber768Draft00",
    }
    if k in mapping:
        return mapping[k]
    if k.startswith("ecdh") and k[4:] in mapping:
        return mapping[k[4:]]
    m = re.match(r"^ffdhe(\d+)$", k)
    if m:
        return f"ffdhe{m.group(1)}"
    return s


def classify_group(g: str) -> dict:
    """Clasifica un grupo de intercambio de claves (ECDH, ffdhe, ML-KEM híbrido...)."""
    n = g.lower()
    if "mlkem1024" in n:
        return C("OK", "KEM post-cuántico ML-KEM-1024", "No", "Sí", "—")
    if "mlkem" in n:
        return C(
            "OK",
            "KEX híbrido post-cuántico (ML-KEM-768)",
            "No",
            "No (CNSA 2.0 exige ML-KEM-1024)",
            "Correcto; para Sistemas de Seguridad Nacional añadir SecP384r1MLKEM1024",
        )
    if "kyber" in n:
        return C(
            "MEDIO",
            "PQ preliminar (Kyber draft, obsoleto)",
            "Parcial",
            "No",
            "Sustituir por X25519MLKEM768 (FIPS 203)",
            DL_KEX,
        )
    m = re.match(r"ffdhe(\d+)", n)
    if m:
        b = int(m.group(1))
        if b < 2048:
            return C("ALTO", f"DH finito {b} bits débil", "Sí", "No", "Usar ≥ ffdhe3072 o ML-KEM", DL_NOW)
        return C(
            "MEDIO",
            f"DH finito {b} bits (clásico)",
            "Sí",
            "No" if b < 3072 else "No (CNSA 1.0 sí)",
            "Habilitar X25519MLKEM768 en TLS 1.3",
            DL_KEX,
        )
    if n in ("secp384r1", "secp521r1"):
        return C(
            "MEDIO",
            "ECDH clásico (P-384/P-521, aprobado CNSA 1.0)",
            "Sí",
            "No",
            "Habilitar SecP384r1MLKEM1024 / X25519MLKEM768",
            DL_KEX,
        )
    if re.match(r"(secp1[0-9]{2}|secp2[0-2][0-9]|sect1|sect2[0-3]|brainpoolp1|prime192|prime239)", n):
        return C("ALTO", "Curva débil/obsoleta (< 224 bits o binaria)", "Sí", "No", "Deshabilitar la curva", DL_NOW)
    return C("MEDIO", "ECDH/DH clásico", "Sí", "No", "Habilitar X25519MLKEM768 (híbrido) en TLS 1.3", DL_KEX)


def classify_dh(bits: int) -> dict:
    """Clasifica un tamaño de parámetros Diffie-Hellman."""
    if bits < 1024:
        return C("CRÍTICO", f"DH {bits} bits (Logjam)", "Sí", "No", "DH ≥ 3072 bits o ECDHE/ML-KEM", DL_NOW)
    if bits < 2048:
        return C("ALTO", f"DH {bits} bits débil (Logjam)", "Sí", "No", "DH ≥ 3072 bits o ECDHE/ML-KEM", DL_NOW)
    if bits < 3072:
        return C("MEDIO", f"DH {bits} bits (clásico)", "Sí", "No", "Habilitar ML-KEM híbrido (TLS 1.3)", DL_KEX)
    return C("MEDIO", f"DH {bits} bits (clásico, CNSA 1.0)", "Sí", "No", "Habilitar ML-KEM híbrido (TLS 1.3)", DL_KEX)


def classify_pubkey(ktype: str, bits: int | None) -> dict:
    """Clasifica la clave pública de un certificado o clave de host."""
    t = (ktype or "").lower()
    b = bits or 0
    pq_reco = "Planificar ML-DSA (FIPS 204); NIST IR 8547 retira RSA/ECC tras 2030 con cualquier tamaño de clave"
    if any(x in t for x in ("ml-dsa", "mldsa", "dilithium", "slh-dsa", "slhdsa", "falcon", "lms", "xmss")):
        return C("OK", "Firma post-cuántica", "No", "Sí" if "ml" in t or "lms" in t or "xmss" in t else "No", "—")
    if "rsa" in t:
        if b and b < 1024:
            return C("CRÍTICO", f"RSA {b} bits factorizable", "Sí", "No", "Reemitir ya con RSA-3072/P-384", DL_NOW)
        if b and b < 2048:
            return C("ALTO", f"RSA {b} bits débil", "Sí", "No", "Reemitir con RSA-3072/P-384", DL_NOW)
        if b and b < 3072:
            return C("MEDIO", f"RSA {b} bits (sólo legado según NSA; base RSA-3072)", "Sí", "No", pq_reco, DL_SIG)
        return C("MEDIO", f"RSA {b or '?'} bits (clásico)", "Sí", "No", pq_reco, DL_SIG)
    if t in ("ec", "ecdsa", "id-ecpublickey", "ecc") or t.startswith("ec"):
        if b and b < 256:
            return C("ALTO", f"ECDSA {b} bits débil", "Sí", "No", "Reemitir con P-384", DL_NOW)
        if b and b >= 384:
            return C("MEDIO", f"ECDSA P-{b} (aprobado CNSA 1.0)", "Sí", "No", pq_reco, DL_SIG)
        return C("MEDIO", f"ECDSA {b or ''} (no aprobado CNSA)".strip(), "Sí", "No", pq_reco, DL_SIG)
    if "ed25519" in t or "ed448" in t or "eddsa" in t:
        return C("MEDIO", "EdDSA (no aprobado CNSA)", "Sí", "No", pq_reco, DL_SIG)
    if "dsa" in t or "dss" in t:
        return C("ALTO", "DSA obsoleto", "Sí", "No", "Reemitir con RSA-3072/P-384 → ML-DSA", DL_NOW)
    return C("INFO", f"Tipo de clave desconocido ({ktype})", "?", "?", "Revisar manualmente")


def classify_sigalg(alg: str) -> dict:
    """Clasifica el algoritmo de firma de un certificado."""
    a = (alg or "").lower().replace(" ", "")
    if not a:
        return C("INFO", "Desconocido", "?", "?", "Revisar")
    if any(x in a for x in ("mldsa", "ml-dsa", "dilithium", "slh-dsa", "slhdsa", "falcon")):
        return C("OK", "Firma post-cuántica", "No", "Sí", "—")
    if "md5" in a or "md2" in a:
        return C("CRÍTICO", "Firma con MD5/MD2 (colisiones)", "Sí", "No", "Reemitir certificado", DL_NOW)
    if re.search(r"sha-?1(?!\d)", a):
        return C("ALTO", "Firma con SHA-1 (colisiones)", "Sí", "No", "Reemitir con SHA-384", DL_NOW)
    cnsa_hash = "sha384" in a or "sha512" in a
    return C(
        "MEDIO",
        "Firma clásica (RSA/ECDSA)" + ("" if cnsa_hash else "; hash no CNSA 2.0"),
        "Sí",
        "No",
        "Migrar a ML-DSA (FIPS 204) con la renovación del certificado",
        DL_SIG,
    )


def classify_ssh(kind: str, name: str) -> dict:
    """Clasifica un algoritmo SSH (KEX, clave de host, cifrado o MAC)."""
    n = name.lower()
    if kind == "SSH KEX":
        if n.startswith("mlkem768x25519"):
            return C("OK", "KEX híbrido PQ ML-KEM-768 + X25519", "No", "No (CNSA 2.0 exige ML-KEM-1024)", "—")
        if "mlkem1024" in n:
            return C("OK", "KEX PQ ML-KEM-1024", "No", "Sí", "—")
        if n.startswith("sntrup761x25519"):
            return C(
                "BAJO",
                "KEX híbrido PQ sntrup761 (no estandarizado por NIST)",
                "No",
                "No",
                "Preferir mlkem768x25519-sha256 (OpenSSH ≥ 10.0)",
            )
        if n == "diffie-hellman-group1-sha1":
            return C("CRÍTICO", "DH 1024 bits + SHA-1", "Sí", "No", "Deshabilitar", DL_NOW)
        if "sha1" in n:
            return C("ALTO", "KEX con SHA-1", "Sí", "No", "Deshabilitar", DL_NOW)
        return C(
            "MEDIO",
            "KEX clásico (vulnerable a HNDL)",
            "Sí",
            "No",
            "Habilitar mlkem768x25519-sha256 (OpenSSH ≥ 10.0)",
            DL_KEX,
        )
    if kind == "SSH clave de host":
        base = n.replace("-cert-v01@openssh.com", "")
        if "mldsa" in base or "ml-dsa" in base:
            return C("OK", "Clave de host post-cuántica", "No", "Sí", "—")
        if base == "ssh-dss":
            return C("CRÍTICO", "DSA 1024 bits", "Sí", "No", "Deshabilitar", DL_NOW)
        if base == "ssh-rsa":
            return C("ALTO", "Firma RSA con SHA-1", "Sí", "No", "Usar rsa-sha2-512 / ecdsa-sha2-nistp384", DL_NOW)
        if "nistp384" in base or "nistp521" in base:
            return C("MEDIO", "ECDSA P-384/P-521 (CNSA 1.0)", "Sí", "No", "Seguir hoja de ruta ML-DSA", DL_SIG)
        if "ed25519" in base or "ed448" in base:
            return C("MEDIO", "EdDSA (no aprobado CNSA)", "Sí", "No", "Seguir hoja de ruta ML-DSA", DL_SIG)
        return C("MEDIO", "Firma clásica", "Sí", "No", "Seguir hoja de ruta ML-DSA", DL_SIG)
    if kind == "SSH cifrado":
        if n in ("none",) or n.startswith("arcfour") or n.startswith("des"):
            return C("CRÍTICO", "Cifrado roto", "N/A", "No", "Deshabilitar", DL_NOW)
        if n.startswith(("3des", "blowfish", "cast128", "idea")):
            return C("ALTO", "Cifrado de 64 bits / obsoleto", "N/A", "No", "Deshabilitar", DL_NOW)
        if n.endswith("-cbc") or "cbc@" in n:
            return C("MEDIO", "Modo CBC", "N/A", "No", "Usar aes256-gcm@openssh.com")
        if n.startswith("aes256-gcm"):
            return C("OK", "AES-256-GCM", "No", "Sí", "—")
        if n.startswith(("aes256", "aes192")):
            return C("OK", n, "No", "No", "Preferir aes256-gcm@openssh.com")
        return C("BAJO", f"{name} robusto, no CNSA 2.0", "No", "No", "Preferir aes256-gcm@openssh.com")
    if kind == "SSH MAC":
        if "md5" in n:
            return C("CRÍTICO", "MAC MD5", "N/A", "No", "Deshabilitar", DL_NOW)
        if n.endswith("-96") or "-96-" in n:
            return C("ALTO", "MAC truncado a 96 bits", "N/A", "No", "Deshabilitar", DL_NOW)
        if "sha1" in n or "umac-64" in n:
            return C("MEDIO", "MAC SHA-1 / UMAC-64", "N/A", "No", "Usar hmac-sha2-512-etm@openssh.com")
        if "sha2-512" in n:
            return C("OK", "HMAC-SHA-512", "N/A", "Sí", "—")
        return C("BAJO", "MAC robusto, no CNSA 2.0", "N/A", "No", "Preferir hmac-sha2-512-etm")
    return C("INFO", name, "?", "?", "")


# ===========================================================================
# MODEL
# ---------------------------------------------------------------------------
# Modelo de datos de un endpoint (host:puerto) y utilidades para acumular lo que aporta
# cada herramienta sin duplicados.
# ===========================================================================


def new_endpoint(asset, ip, hostname, target, port, proto, svc) -> dict:
    """Crea el registro de un endpoint (host:puerto) a partir del servicio detectado por nmap."""
    return {
        "key": f"{target}:{port}",
        "asset": asset["raw"],
        "assets": [asset["raw"]],
        "asset_kind": asset["kind"],
        "target": target,
        "ip": ip,
        "hostname": hostname,
        "port": int(port),
        "proto": proto,
        "service": svc.get("name", ""),
        "product": svc.get("product", ""),
        "version": svc.get("version", ""),
        "extrainfo": svc.get("extrainfo", ""),
        "tunnel": svc.get("tunnel", ""),
        "cpes": svc.get("cpes", []),
        "tls": False,
        "starttls": None,
        "ssh": False,
        "protocols": {},
        "suites": {},
        "groups": {},
        "dh": {},
        "certs": [],
        "ssh_algos": {},
        "ssh_hostkeys": [],
        "findings": [],
        "pq_probe": {},
        "grades": {},
        "scripts": {},
        "testssl_raw": 0,
        "testssl_items": [],
        "raw_files": [],
        "_level": None,
        "_action": "",
    }


def add_set(d: dict, key, source: str, extra: dict | None = None):
    """Añade una clave a un diccionario de elementos anotando la fuente que la aporta."""
    e = d.setdefault(key, {"sources": set()})
    e["sources"].add(source)
    if extra:
        for k, v in extra.items():
            if isinstance(v, set):
                e.setdefault(k, set()).update(v)
            elif v and not e.get(k):
                e[k] = v
    return e


def add_suite(ep, name, proto, source, openssl_name=None):
    """Registra una suite de cifrado; las variantes IANA/OpenSSL de la misma suite se fusionan."""
    name = re.sub(r"^TLS_AKE_WITH_", "TLS_", name.strip())
    if not name:
        return
    p = suite_props(name)
    e = ep["suites"].setdefault(p["canon"], {"sources": set(), "protos": set(), "names": set(), "iana": None})
    e["sources"].add(source)
    if proto:
        e["protos"].add(proto)
    e["names"].add(name)
    if openssl_name:
        e["names"].add(openssl_name)
    if name.upper().startswith("TLS_") and not e["iana"]:
        e["iana"] = name


def add_group(ep, name, source, proto=None):
    """Registra un grupo de intercambio de claves normalizado."""
    g = norm_group(name)
    if not g:
        return
    add_set(ep["groups"], g, source, {"protos": {proto} if proto else set()})


def add_finding(ep, source, fid, title, risk, detail="", cves=None, confianza="Alta"):
    """Registra un hallazgo (sin duplicar el mismo id de la misma fuente)."""
    for f in ep["findings"]:
        if f["id"] == fid and f["source"] == source:
            return
    ep["findings"].append(
        {
            "source": source,
            "id": fid,
            "title": title,
            "risk": risk,
            "detail": detail,
            "cves": sorted(set(cves or [])),
            "confianza": confianza,
        }
    )


def merged_cert(ep) -> dict | None:
    """Fusiona el certificado visto por testssl, sslscan y nmap (por ese orden de preferencia)."""
    if not ep["certs"]:
        return None
    order = {"testssl": 0, "sslscan": 1, "nmap": 2}
    m = {"sources": set()}
    for c in sorted(ep["certs"], key=lambda c: order.get(c["source"], 9)):
        m["sources"].add(c["source"])
        for k, v in c.items():
            if k != "source" and v not in (None, "") and k not in m:
                m[k] = v
    return m


def parse_dt(s: str) -> dt.datetime | None:
    """Interpreta las fechas en los formatos de nmap, sslscan, testssl y crt.sh."""
    if not s:
        return None
    s = " ".join(str(s).replace("GMT", "").replace("UTC", "").split()).strip()
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M", "%b %d %H:%M:%S %Y", "%Y-%m-%d"):
        try:
            return dt.datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def split_list(v) -> list[str]:
    """Separa una celda con varios activos/endpoints unidos por LIST_SEP."""
    return [x for x in str(v or "").split(LIST_SEP) if x]


# ===========================================================================
# NMAP
# ---------------------------------------------------------------------------
# Descubrimiento con nmap -sV y NSE criptográficos; interpreta la salida XML.
# ===========================================================================


def nse_table_to_obj(node):
    """Convierte <table>/<elem> de NSE en dict/list de Python."""
    elems = node.findall("elem")
    tables = node.findall("table")
    if all(e.get("key") is None for e in elems) and all(t.get("key") is None for t in tables) and (elems or tables):
        return [e.text or "" for e in elems] + [nse_table_to_obj(t) for t in tables]
    obj = {}
    for e in elems:
        obj[e.get("key") or str(len(obj))] = e.text or ""
    for t in tables:
        obj[t.get("key") or str(len(obj))] = nse_table_to_obj(t)
    return obj


def build_nmap_cmd(asset: dict, args, nmap_bin: str, xml_path: Path) -> list[str]:
    """Construye la línea de comandos de nmap para un activo."""
    # fmt: off
    cmd = [nmap_bin, "-Pn", "-sV", "--version-intensity", "7", "-T4", "--open",
           "--script", ",".join(NSE_SCRIPTS), "--script-timeout", f"{args.script_timeout}s",
           "--host-timeout", f"{args.host_timeout}s", "-oX", str(xml_path)]
    # fmt: on
    if args.top_ports and not asset["ports"]:
        cmd += ["--top-ports", str(args.top_ports)]
    else:
        cmd += ["-p", ",".join(str(p) for p in asset["ports"]) if asset["ports"] else args.ports]
    if asset["ipv6"]:
        cmd.append("-6")
    if args.nmap_args:
        cmd += shlex.split(args.nmap_args)
    cmd.append(asset["host"])
    return cmd


def run_nmap(asset: dict, args, tools: dict, rawdir: Path) -> list[dict]:
    """Ejecuta nmap sobre un activo y devuelve sus endpoints (uno por puerto abierto)."""
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", asset["raw"])[:80]
    xml_path = rawdir / f"nmap_{safe}.xml"
    note("INFO", "nmap", f"Escaneando {asset['raw']} ...")
    _, out = run(build_nmap_cmd(asset, args, tools["nmap"], xml_path), args.host_timeout + 120, "nmap")
    if not xml_path.exists():
        note("ERROR", "nmap", f"{asset['raw']}: nmap no generó XML ({out.strip()[:200]})")
        return []
    eps = parse_nmap_xml(xml_path, asset)
    note("INFO", "nmap", f"{asset['raw']}: {len(eps)} servicios abiertos")
    return eps


def parse_nmap_xml(xml_path: Path, asset: dict) -> list[dict]:
    """Convierte el XML de nmap en endpoints: servicio, versión/CPE, salidas NSE y tipo (TLS/STARTTLS/SSH)."""
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError as e:
        note("ERROR", "nmap", f"{asset['raw']}: XML de nmap no válido: {e}")
        return []
    eps = []
    for h in root.findall("host"):
        addr = next(
            (a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), asset["host"]
        )
        hn = h.find("hostnames/hostname")
        ptr = hn.get("name") if hn is not None else ""
        hostname = asset["host"] if asset["kind"] == "dns" else ptr
        target = asset["host"] if asset["kind"] == "dns" else addr
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            s = p.find("service")
            svc = {}
            if s is not None:
                svc = {k: s.get(k, "") for k in ("name", "product", "version", "extrainfo", "tunnel")}
                svc["cpes"] = [c.text for c in s.findall("cpe") if c.text]
            ep = new_endpoint(asset, addr, hostname, target, p.get("portid"), p.get("protocol"), svc)
            ep["raw_files"].append(str(xml_path))
            for sc in p.findall("script"):
                ep["scripts"][sc.get("id")] = {"output": sc.get("output", ""), "obj": nse_table_to_obj(sc)}
            parse_nmap_scripts(ep)
            name = (svc.get("name") or "").lower()
            has_ssl = any(k in ep["scripts"] for k in ("ssl-enum-ciphers", "ssl-cert"))
            if svc.get("tunnel") == "ssl" or has_ssl or name in ("https", "imaps", "pop3s", "ldaps", "smtps", "ftps"):
                ep["tls"] = True
                if svc.get("tunnel") != "ssl" and name in STARTTLS_SERVICES:
                    ep["starttls"] = STARTTLS_SERVICES[name]
            if name == "ssh" or "ssh2-enum-algos" in ep["scripts"]:
                ep["ssh"] = True
            eps.append(ep)
    return eps


def parse_nmap_scripts(ep):
    """Extrae de las salidas NSE protocolos, suites, grupos, certificado, algoritmos SSH y vulnerabilidades."""
    sc = ep["scripts"]
    # ssl-enum-ciphers
    if "ssl-enum-ciphers" in sc:
        obj = sc["ssl-enum-ciphers"]["obj"]
        if isinstance(obj, dict):
            for pkey, pdata in obj.items():
                proto = norm_proto(pkey)
                if pkey == "least strength":
                    ep["grades"]["nmap"] = pdata
                if not proto or not isinstance(pdata, dict):
                    continue
                add_set(ep["protocols"], proto, "nmap")
                for c in pdata.get("ciphers") or []:
                    if not isinstance(c, dict) or not c.get("name"):
                        continue
                    add_suite(ep, c["name"], proto, "nmap")
                    kx = (c.get("kex_info") or "").lower()
                    m = re.match(r"^dh (\d+)", kx)
                    if m:
                        add_set(ep["dh"], int(m.group(1)), "nmap")
                    elif kx and not kx.startswith("rsa"):
                        add_group(ep, kx, "nmap", proto)
                warnings = pdata.get("warnings") or []
                for w in warnings if isinstance(warnings, list) else warnings.values():
                    wl = w.lower()
                    r = (
                        "CRÍTICO"
                        if any(x in wl for x in ("rc4", "export", "null", "anonymous", "md5"))
                        else "ALTO"
                        if any(x in wl for x in ("sweet32", "sha1", "lower strength"))
                        else "MEDIO"
                    )
                    add_finding(ep, "nmap", f"ssl-enum-ciphers:{w[:60]}", f"{proto}: {w}", r)
    # ssl-cert
    if "ssl-cert" in sc and isinstance(sc["ssl-cert"]["obj"], dict):
        o = sc["ssl-cert"]["obj"]
        san = ""
        for ext in (
            (o.get("extensions") or {}).values()
            if isinstance(o.get("extensions"), dict)
            else (o.get("extensions") or [])
        ):
            if isinstance(ext, dict) and "Subject Alternative Name" in ext.get("name", ""):
                san = ext.get("value", "")
        pk = o.get("pubkey") or {}
        subj = o.get("subject") or {}
        iss = o.get("issuer") or {}
        val = o.get("validity") or {}
        ep["certs"].append(
            {
                "source": "nmap",
                "subject": subj.get("commonName", "") if isinstance(subj, dict) else "",
                "san": san.replace("DNS:", "").strip(),
                "issuer": ", ".join(f"{k}={v}" for k, v in iss.items()) if isinstance(iss, dict) else "",
                "key_type": pk.get("type", "") if isinstance(pk, dict) else "",
                "key_bits": int(pk.get("bits")) if isinstance(pk, dict) and str(pk.get("bits", "")).isdigit() else None,
                "sig_alg": o.get("sig_algo", ""),
                "not_before": val.get("notBefore", "") if isinstance(val, dict) else "",
                "not_after": val.get("notAfter", "") if isinstance(val, dict) else "",
                "self_signed": isinstance(subj, dict) and isinstance(iss, dict) and subj == iss,
                "serial": "",
            }
        )
    # ssh2-enum-algos
    if "ssh2-enum-algos" in sc and isinstance(sc["ssh2-enum-algos"]["obj"], dict):
        o = sc["ssh2-enum-algos"]["obj"]
        mapping = {
            "kex_algorithms": "SSH KEX",
            "server_host_key_algorithms": "SSH clave de host",
            "encryption_algorithms": "SSH cifrado",
            "mac_algorithms": "SSH MAC",
        }
        for k, kind in mapping.items():
            vals = o.get(k) or []
            ep["ssh_algos"][kind] = list(vals) if isinstance(vals, list) else list(vals.values())
        ep["ssh_algos"]["compresión"] = list(o.get("compression_algorithms") or [])
    # ssh-hostkey
    if "ssh-hostkey" in sc:
        o = sc["ssh-hostkey"]["obj"]
        for k in o if isinstance(o, list) else (o.values() if isinstance(o, dict) else []):
            if isinstance(k, dict) and k.get("type"):
                ep["ssh_hostkeys"].append(
                    {"type": k.get("type"), "bits": k.get("bits"), "fingerprint": k.get("fingerprint", "")}
                )
    # sshv1
    if "sshv1" in sc and "true" in sc["sshv1"]["output"].lower():
        add_finding(ep, "nmap", "sshv1", "Servidor admite SSH-1", "CRÍTICO", sc["sshv1"]["output"].strip())
    # rdp-enum-encryption
    if "rdp-enum-encryption" in sc:
        out = sc["rdp-enum-encryption"]["output"]
        if (
            re.search(r"Native RDP:\s*SUCCESS", out)
            or "RDP Protocol" in out
            and "SUCCESS" in out
            and "CredSSP" not in out
        ):
            add_finding(
                ep, "nmap", "rdp-native", "RDP admite seguridad nativa RDP (sin TLS/NLA)", "ALTO", out.strip()[:500]
            )
        if re.search(r"40-bit|56-bit|Low", out):
            add_finding(ep, "nmap", "rdp-weak", "RDP admite cifrado de baja intensidad", "ALTO", out.strip()[:500])
    # NSE de vulnerabilidades
    for sid, data in sc.items():
        out = data["output"]
        if "VULNERABLE" not in out.upper() or sid in ("ssl-enum-ciphers",):
            continue
        blocks = data["obj"].values() if isinstance(data["obj"], dict) else []
        found = False
        for b in blocks:
            if not isinstance(b, dict):
                continue
            state = (b.get("state") or "").upper()
            if "VULNERABLE" in state and "NOT VULNERABLE" not in state:
                found = True
                ids = json.dumps(b.get("ids", ""))
                cves = re.findall(r"CVE-\d{4}-\d{4,}", ids + json.dumps(b))
                add_finding(ep, "nmap", sid, b.get("title", sid), "MEDIO" if "LIKELY" in state else "ALTO", state, cves)
        if not found and re.search(r"State:\s*(LIKELY )?VULNERABLE", out):
            add_finding(ep, "nmap", sid, sid, "ALTO", out.strip()[:400], re.findall(r"CVE-\d{4}-\d{4,}", out))


# ===========================================================================
# TESTSSL
# ---------------------------------------------------------------------------
# Análisis TLS con testssl.sh (salida JSON).
# ===========================================================================


def run_testssl(ep, args, tools, rawdir: Path) -> dict:
    """Ejecuta testssl.sh sobre un endpoint (con STARTTLS si procede) y devuelve sus resultados JSON."""
    phase = "testssl"
    out = rawdir / f"testssl_{re.sub(r'[^A-Za-z0-9._-]', '_', ep['key'])}.json"
    cmd = [
        tools["testssl"],
        "--quiet",
        "--warnings",
        "batch",
        "--color",
        "0",
        "--ip",
        "one",
        "--overwrite",
        "--jsonfile",
        str(out),
        "--connect-timeout",
        "10",
        "--openssl-timeout",
        "10",
    ]
    if args.testssl_mode == "fast":
        cmd += ["--protocols", "--std", "--fs", "--server-defaults", "--vulnerable", "--cipher-per-proto"]
    if ep["starttls"]:
        if ep["starttls"] not in TESTSSL_STARTTLS:
            return {"ok": False}
        cmd += ["-t", ep["starttls"]]
    if args.testssl_args:
        cmd += shlex.split(args.testssl_args)
    host = f"[{ep['target']}]" if ":" in ep["target"] else ep["target"]
    cmd.append(f"{host}:{ep['port']}")
    note("INFO", phase, f"{ep['key']} ...")
    run(cmd, args.tool_timeout, phase)
    if not out.exists() or out.stat().st_size == 0:
        note("WARN", phase, f"{ep['key']}: sin resultados JSON")
        return {"ok": False}
    try:
        data = json.loads(out.read_text(errors="replace"))
    except json.JSONDecodeError as e:
        note("WARN", phase, f"{ep['key']}: JSON no válido ({e})")
        return {"ok": False}
    if isinstance(data, dict):  # --jsonfile-pretty
        items = []
        for sr in data.get("scanResult", []):
            for v in sr.values():
                if isinstance(v, list):
                    items += v
        data = items
    return {"ok": True, "items": data, "path": str(out)}


SKIP_TESTSSL_FINDINGS = (
    "cipher-",
    "cipher_x",
    "clientsimulation",
    "supportedciphers",
    "cert ",
    "grade_cap",
    "rating_",
    "_score",
    "intermediate_cert ",
    "cert_fingerprint",
    "overall_grade",
    "security_headers",
    "banner_",
    "cookie_",
    "HTTP_",
    "X-Frame",
    "X-Content",
    "Content-Security",
    "Referrer",
    "Permissions",
)


def parse_testssl(ep, items):
    """Incorpora al endpoint protocolos, suites, grupos/KEM, certificado y hallazgos de testssl."""
    ep["testssl_items"] = items
    certs = {}
    for f in items:
        fid = f.get("id", "")
        sev = (f.get("severity") or "").upper()
        fin = f.get("finding") or ""
        fl = fin.lower()
        ep["testssl_raw"] += 1
        if sev in ("FATAL",) or fid in ("scanProblem",):
            note("WARN", "testssl", f"{ep['key']}: {fid} {fin[:150]}")
        proto = norm_proto(fid)
        if proto and fid in ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3"):
            if fl.startswith("offered"):
                add_set(ep["protocols"], proto, "testssl")
            continue
        m = re.match(r"^cipher[-_](tls|ssl)", fid)
        if m:
            toks = fin.split()
            if len(toks) >= 3:
                p = norm_proto(toks[0])
                iana = toks[-1] if toks[-1].upper().startswith(("TLS_", "SSL_")) else None
                add_suite(ep, iana or toks[2], p, "testssl", toks[2])
                if len(toks) > 4 and toks[3] == "DH" and toks[4].isdigit():
                    add_set(ep["dh"], int(toks[4]), "testssl")
            continue
        if fid.startswith("supportedciphers_") or fid.startswith("cipherorder_"):
            p = norm_proto(fid.split("_", 1)[1].replace("_", "."))
            for c in fin.split():
                if re.match(r"^[A-Z0-9_-]+$", c):
                    add_suite(ep, c, p, "testssl")
            continue
        if fid in ("FS_ECDHE_curves", "FS_KEMs", "FS_TLS13_groups", "FS_groups"):
            none_offered = fl.startswith("no ") or "not" in fl.split()[:2]
            if not none_offered:
                for tok in fin.split():
                    if re.match(r"^[A-Za-z0-9_-]{4,}$", tok):
                        add_group(ep, tok, "testssl")
                continue
            if fid != "FS_KEMs":
                continue
            # Sin KEM post-cuántico: se anota en el endpoint y se registra como hallazgo (más abajo)
            ep["grades"]["testssl_kem"] = fin
        if fid == "DH_groups":
            for mm in re.findall(r"ffdhe\d+", fin):
                add_group(ep, mm, "testssl")
        if fid == "overall_grade":
            ep["grades"]["testssl"] = fin
        if fid.startswith("cert_"):
            base, _, suffix = fid.partition(" ")
            c = certs.setdefault(suffix or "#1", {"source": "testssl"})
            if base == "cert_keySize":
                parts = fin.split()
                c["key_type"] = parts[0] if parts else ""
                c["key_bits"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
                cm = re.search(r"curve\s+([\w-]+)", fin)
                if cm:
                    c["curve"] = cm.group(1)
            elif base == "cert_signatureAlgorithm":
                c["sig_alg"] = fin
            elif base == "cert_notAfter":
                c["not_after"] = fin
            elif base == "cert_notBefore":
                c["not_before"] = fin
            elif base == "cert_commonName":
                c["subject"] = fin
            elif base == "cert_subjectAltName":
                c["san"] = "" if fl.startswith("no san") else fin
            elif base == "cert_caIssuers":
                c["issuer"] = fin
            elif base == "cert_serialNumber":
                c["serial"] = fin
            elif base == "cert_chain_of_trust":
                c["self_signed"] = "self signed" in fl
                c["trust"] = fin
        # Hallazgos
        if sev in SEV_TESTSSL and not fid.startswith(SKIP_TESTSSL_FINDINGS):
            not_vuln = fl.startswith("not vulnerable") or fl.startswith("no ") and "vulnerab" in fl
            cves = [] if not_vuln else (f.get("cve") or "").split()
            add_finding(
                ep,
                "testssl",
                fid,
                f"{fid}: {fin[:160]}",
                SEV_TESTSSL[sev],
                fin,
                cves,
                "Alta" if cves and sev in ("HIGH", "CRITICAL", "MEDIUM") else "Media",
            )
    for c in certs.values():
        ep["certs"].append(c)


# ===========================================================================
# SSLSCAN
# ---------------------------------------------------------------------------
# Análisis TLS con sslscan (salida XML).
# ===========================================================================


def run_sslscan(ep, args, tools, rawdir: Path) -> dict:
    """Ejecuta sslscan sobre un endpoint y devuelve el XML."""
    phase = "sslscan"
    out = rawdir / f"sslscan_{re.sub(r'[^A-Za-z0-9._-]', '_', ep['key'])}.xml"
    cmd = [
        tools["sslscan"],
        "--no-colour",
        "--show-certificate",
        "--show-sigs",
        f"--xml={out}",
        "--connect-timeout=10",
        "--timeout=10",
    ]
    if ep["starttls"]:
        flag = SSLSCAN_STARTTLS.get(ep["starttls"])
        if not flag:
            return {"ok": False}
        cmd.append(flag)
    if ep["hostname"] and ep["target"] != ep["hostname"]:
        cmd.append(f"--sni-name={ep['hostname']}")
    host = f"[{ep['target']}]" if ":" in ep["target"] else ep["target"]
    cmd.append(f"{host}:{ep['port']}")
    note("INFO", phase, f"{ep['key']} ...")
    rc, txt = run(cmd, args.tool_timeout, phase)
    if rc == 1 and "unrecognized option" in txt:  # versiones antiguas sin --show-sigs
        cmd.remove("--show-sigs")
        run(cmd, args.tool_timeout, phase)
    if not out.exists():
        return {"ok": False}
    try:
        return {"ok": True, "root": ET.parse(out).getroot(), "path": str(out)}
    except ET.ParseError as e:
        note("WARN", phase, f"{ep['key']}: XML no válido ({e})")
        return {"ok": False}


def parse_sslscan(ep, root):
    """Incorpora al endpoint protocolos, suites, grupos, certificado y vulnerabilidades de sslscan."""
    t = root.find("ssltest")
    if t is None:
        return
    for p in t.findall("protocol"):
        if p.get("enabled") == "1":
            name = f"SSLv{p.get('version')}" if p.get("type") == "ssl" else f"TLSv{p.get('version')}"
            proto = norm_proto(name)
            if proto:
                add_set(ep["protocols"], proto, "sslscan")
    for c in t.findall("cipher"):
        if c.get("status") not in ("accepted", "preferred"):
            continue
        proto = norm_proto(c.get("sslversion", ""))
        add_suite(ep, c.get("cipher", ""), proto, "sslscan")
        if c.get("curve"):
            add_group(ep, c.get("curve") if c.get("curve") != "25519" else "x25519", "sslscan", proto)
        if c.get("dhebits", "").isdigit():
            add_set(ep["dh"], int(c.get("dhebits")), "sslscan")
    for g in t.findall("group"):
        add_group(ep, g.get("name", ""), "sslscan", norm_proto(g.get("sslversion", "")))
    for hb in t.findall("heartbleed"):
        if hb.get("vulnerable") == "1":
            add_finding(
                ep,
                "sslscan",
                "heartbleed",
                f"Heartbleed ({hb.get('sslversion')})",
                "CRÍTICO",
                "sslscan: vulnerable",
                ["CVE-2014-0160"],
            )
    rn = t.find("renegotiation")
    if rn is not None and rn.get("supported") == "1" and rn.get("secure") == "0":
        add_finding(ep, "sslscan", "insecure-reneg", "Renegociación insegura", "ALTO", "sslscan", ["CVE-2009-3555"])
    cp = t.find("compression")
    if cp is not None and cp.get("supported") == "1":
        add_finding(ep, "sslscan", "compression", "Compresión TLS (CRIME)", "ALTO", "sslscan", ["CVE-2012-4929"])
    fb = t.find("fallback")
    if fb is not None and fb.get("supported") == "0":
        add_finding(ep, "sslscan", "no-fallback-scsv", "Sin TLS_FALLBACK_SCSV", "BAJO", "sslscan")
    cert = None
    for ce in t.findall(".//certificate"):
        if ce.get("type") == "short":
            cert = ce
    if cert is not None:
        pk = cert.find("pk")

        def tx(tag):
            e = cert.find(tag)
            return (e.text or "").strip() if e is not None else ""

        ep["certs"].append(
            {
                "source": "sslscan",
                "subject": tx("subject"),
                "san": tx("altnames").replace("DNS:", ""),
                "issuer": tx("issuer"),
                "sig_alg": tx("signature-algorithm"),
                "key_type": pk.get("type", "") if pk is not None else "",
                "key_bits": int(pk.get("bits")) if pk is not None and str(pk.get("bits", "")).isdigit() else None,
                "not_before": tx("not-valid-before"),
                "not_after": tx("not-valid-after"),
                "self_signed": tx("self-signed") == "true",
                "serial": "",
            }
        )


# ===========================================================================
# PQPROBE
# ---------------------------------------------------------------------------
# Sonda directa de grupos híbridos ML-KEM con openssl s_client (requiere OpenSSL >= 3.5).
# ===========================================================================


def pq_probe(ep, args, tools) -> dict:
    """Prueba un handshake TLS 1.3 con cada grupo híbrido ML-KEM; devuelve {grupo: soportado}."""
    res = {}
    if ep["starttls"] and ep["starttls"] not in OPENSSL_STARTTLS:
        return res
    host = f"[{ep['target']}]" if ":" in ep["target"] else ep["target"]
    for g in PQ_PROBE_GROUPS:
        cmd = [tools["openssl"], "s_client", "-connect", f"{host}:{ep['port']}", "-tls1_3", "-groups", g, "-brief"]
        if ep["hostname"]:
            cmd += ["-servername", ep["hostname"]]
        if ep["starttls"]:
            cmd += ["-starttls", ep["starttls"]]
        rc, out = run(cmd, 20, "pq-probe", stdin_text="Q\n")
        neg = re.search(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key):\s*([\w-]+)", out)
        # Con -groups limitado a un único grupo, un handshake TLS 1.3 correcto implica soporte
        res[g] = bool(neg and "MLKEM" in neg.group(1).upper()) or (
            rc == 0 and "TLSv1.3" in out and "alert" not in out.lower()
        )
    return res


# ===========================================================================
# CRTSH
# ---------------------------------------------------------------------------
# Consulta de Certificate Transparency en crt.sh y análisis opcional de los certificados.
# ===========================================================================

try:  # opcional: análisis de los certificados descargados de crt.sh
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    HAVE_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTOGRAPHY = False


def crtsh_lookup(http: HTTP, cache: Cache, name: str, args) -> list[dict]:
    """Consulta crt.sh para un nombre DNS y, opcionalmente, analiza los certificados vigentes más recientes."""
    q = f"%.{name}" if args.crtsh_subdomains else name
    ck = f"{q}|{args.crtsh_exclude_expired}"
    rows = cache.get("crtsh", ck, 12)
    if rows is None:
        params = {"q": q, "output": "json"}
        if args.crtsh_exclude_expired:
            params["exclude"] = "expired"
        rows = http.get(CRTSH, params=params, timeout=90, phase="crt.sh") or []
        cache.set("crtsh", ck, rows)
        time.sleep(1.5)
    out, seen = [], set()
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    for r in rows:
        if r.get("id") in seen:
            continue
        seen.add(r.get("id"))
        na = parse_dt(r.get("not_after", ""))
        out.append(
            {
                "consulta": name,
                "crt_id": r.get("id"),
                "logged_at": r.get("entry_timestamp", "")[:19],
                "not_before": r.get("not_before", "")[:19],
                "not_after": r.get("not_after", "")[:19],
                "estado": "Vigente" if na and na > now else "Caducado",
                "issuer": r.get("issuer_name", ""),
                "common_name": r.get("common_name", ""),
                "san": ", ".join(sorted(set((r.get("name_value") or "").split("\n")))),
                "serial": (r.get("serial_number") or "").upper(),
            }
        )
    out.sort(key=lambda x: x["not_before"], reverse=True)
    if args.crtsh_deep and not HAVE_CRYPTOGRAPHY:
        note("INFO", "crt.sh", "Instale 'cryptography' para analizar las claves de los certificados de CT")
    if args.crtsh_deep and HAVE_CRYPTOGRAPHY:
        for row in [r for r in out if r["estado"] == "Vigente"][: args.crtsh_deep]:
            pem = cache.get("crtsh_pem", str(row["crt_id"]), 24 * 30)
            if pem is None:
                pem = http.get(CRTSH, params={"d": row["crt_id"]}, timeout=60, phase="crt.sh", expect="text") or ""
                cache.set("crtsh_pem", str(row["crt_id"]), pem)
            row.update(analyze_pem(pem))
    return out


def analyze_pem(pem: str) -> dict:
    """Extrae tipo y tamaño de clave y algoritmo de firma de un certificado PEM."""
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except Exception:
        return {"key_type": "no analizable (¿PQC?)"}
    res = {}
    try:
        pk = cert.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            res["key_type"], res["key_bits"] = "RSA", pk.key_size
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            res["key_type"], res["key_bits"] = "EC", pk.curve.key_size
        elif isinstance(pk, ed25519.Ed25519PublicKey):
            res["key_type"], res["key_bits"] = "Ed25519", 256
        elif isinstance(pk, ed448.Ed448PublicKey):
            res["key_type"], res["key_bits"] = "Ed448", 456
        elif isinstance(pk, dsa.DSAPublicKey):
            res["key_type"], res["key_bits"] = "DSA", pk.key_size
    except Exception:
        res["key_type"] = "desconocido (¿PQC?)"
    try:
        res["sig_alg"] = cert.signature_algorithm_oid._name
    except Exception:
        res["sig_alg"] = cert.signature_algorithm_oid.dotted_string
    return res


# ===========================================================================
# HTTP
# ---------------------------------------------------------------------------
# Cliente HTTP con reintentos y cortocircuito por host, caché en disco y limitador de tasa.
# ===========================================================================


class HTTP:
    """Cliente HTTP con reintentos; si un host no responde, se deja de consultar en la ejecución."""

    def __init__(self, cache: Cache, offline: bool):
        self.s = requests.Session()
        self.s.headers["User-Agent"] = f"Post_Quantum_Crypto_Vulns/{__version__}"
        self.cache = cache
        self.offline = offline
        self.down: set[str] = set()
        self.lock = threading.Lock()

    def get(self, url, params=None, headers=None, timeout=60, retries=4, phase="http", expect="json"):
        if self.offline:
            return None
        host = urlparse(url).hostname or url
        if host in self.down:
            return None
        conn_errors = 0
        for attempt in range(1, retries + 1):
            try:
                r = self.s.get(url, params=params, headers=headers, timeout=timeout)
                if r.status_code in (403, 429, 500, 502, 503, 504):
                    wait = min(60, 6 * attempt)
                    note("DEBUG", phase, f"HTTP {r.status_code} en {url}; reintento en {wait}s")
                    time.sleep(wait)
                    continue
                if r.status_code == 404:
                    return None
                r.raise_for_status()
                return r.json() if expect == "json" else r.text
            except (requests.RequestException, ValueError) as e:
                if isinstance(e, (requests.ConnectionError, requests.Timeout)):
                    conn_errors += 1
                if attempt == retries:
                    note("WARN", phase, f"Fallo consultando {url}: {str(e)[:200]}")
                    if conn_errors == retries:
                        with self.lock:
                            self.down.add(host)
                        note(
                            "ERROR",
                            phase,
                            f"{host} no es accesible: se omiten el resto de consultas a ese servicio en esta ejecución",
                        )
                    return None
                time.sleep(3 * attempt)
        note("WARN", phase, f"Sin respuesta válida de {url} tras {retries} intentos")
        return None


class Cache:
    """Caché JSON en disco con caducidad por entrada."""

    def __init__(self, path: Path | None):
        self.path = path
        self.lock = threading.Lock()
        self.data = {}
        if path and path.exists():
            try:
                self.data = json.loads(path.read_text())
            except Exception:
                self.data = {}

    def get(self, ns, key, ttl_h):
        e = self.data.get(ns, {}).get(key)
        if e and time.time() - e["t"] < ttl_h * 3600:
            return e["v"]
        return None

    def set(self, ns, key, value):
        with self.lock:
            self.data.setdefault(ns, {})[key] = {"t": time.time(), "v": value}

    def save(self):
        if not self.path:
            return
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data))
            tmp.replace(self.path)


class RateLimiter:
    """Garantiza un intervalo mínimo entre peticiones (límites de NVD)."""

    def __init__(self, interval):
        self.interval, self.last, self.lock = interval, 0.0, threading.Lock()

    def wait(self):
        with self.lock:
            d = self.last + self.interval - time.time()
            if d > 0:
                time.sleep(d)
            self.last = time.time()


# ===========================================================================
# KB
# ---------------------------------------------------------------------------
# Base de conocimiento: nombre, descripción (en español) y remediación de las vulnerabilidades
# criptográficas habituales y de los hallazgos de configuración.
# ===========================================================================

_ROBOT = (
    "ROBOT (Return Of Bleichenbacher's Oracle Threat)",
    "El servidor actúa como oráculo de relleno PKCS#1 v1.5 en el intercambio de claves RSA. Un atacante puede "
    "descifrar sesiones TLS grabadas que usaron RSA estático o firmar mensajes con la clave del servidor sin conocerla.",
    "Deshabilitar las suites de intercambio RSA estático (TLS_RSA_*) y actualizar la pila TLS o el firmware del balanceador.",
)

_SWEET32 = (
    "SWEET32",
    "Ataque de cumpleaños contra cifrados de bloque de 64 bits (3DES, Blowfish, IDEA). En sesiones largas un atacante "
    "que captura unos cientos de GB de tráfico puede recuperar fragmentos de texto en claro, como cookies de sesión.",
    "Eliminar 3DES/IDEA/Blowfish de la configuración; usar sólo AES-GCM o ChaCha20-Poly1305.",
)

_DROWN = (
    "DROWN",
    "Un servidor que admite SSLv2, o que comparte clave RSA con otro que lo admite, permite descifrar sesiones TLS "
    "modernas mediante un oráculo Bleichenbacher sobre SSLv2.",
    "Deshabilitar SSLv2 en todos los servicios que compartan el certificado o la clave privada y reemitir la clave.",
)

_RC4 = (
    "RC4 (Bar Mitzvah / NOMORE)",
    "RC4 tiene sesgos estadísticos en su flujo de claves que permiten recuperar texto en claro repetido (cookies, "
    "contraseñas) a partir de muchas sesiones. RFC 7465 prohíbe su uso en TLS.",
    "Eliminar todas las suites RC4.",
)

VULN_KB: dict[str, tuple[str, str, str]] = {
    # ---- CVE criptográficos frecuentes
    "CVE-2014-0160": (
        "Heartbleed",
        "Lectura fuera de límites en la extensión Heartbeat de OpenSSL 1.0.1–1.0.1f. Un atacante remoto sin "
        "autenticar lee hasta 64 KB de memoria del proceso por petición: claves privadas, credenciales y datos de sesión.",
        "Actualizar OpenSSL, revocar y reemitir los certificados y rotar credenciales y cookies de sesión.",
    ),
    "CVE-2014-0224": (
        "CCS Injection",
        "OpenSSL acepta mensajes ChangeCipherSpec prematuros, lo que permite a un atacante en posición MitM forzar "
        "claves débiles y descifrar o modificar el tráfico.",
        "Actualizar OpenSSL a una versión corregida.",
    ),
    "CVE-2016-9244": (
        "Ticketbleed",
        "Determinados dispositivos F5 BIG-IP devuelven hasta 31 bytes de memoria no inicializada en el Session ID "
        "cuando se usan session tickets, lo que filtra datos de otras sesiones.",
        "Aplicar la corrección de F5 o deshabilitar los session tickets.",
    ),
    "CVE-2017-17382": _ROBOT,
    "CVE-2017-17427": _ROBOT,
    "CVE-2017-17428": _ROBOT,
    "CVE-2017-13098": _ROBOT,
    "CVE-2017-1000385": _ROBOT,
    "CVE-2017-13099": _ROBOT,
    "CVE-2016-6883": _ROBOT,
    "CVE-2012-5081": _ROBOT,
    "CVE-2017-6168": _ROBOT,
    "CVE-2009-3555": (
        "Renegociación TLS insegura",
        "Sin la extensión de renegociación segura (RFC 5746), un atacante MitM puede inyectar texto en claro al "
        "comienzo de una sesión legítima del cliente.",
        "Habilitar la renegociación segura (RFC 5746) o deshabilitar la renegociación.",
    ),
    "CVE-2011-1473": (
        "Renegociación iniciada por el cliente (DoS)",
        "El servidor permite que el cliente inicie renegociaciones; cada una obliga a hacer operaciones de clave "
        "pública costosas, lo que facilita una denegación de servicio con pocos recursos.",
        "Deshabilitar la renegociación iniciada por el cliente o limitar su tasa.",
    ),
    "CVE-2012-4929": (
        "CRIME",
        "La compresión a nivel TLS (o SPDY) permite deducir secretos, como cookies, observando el tamaño de los "
        "registros cifrados cuando el atacante controla parte del texto en claro.",
        "Deshabilitar la compresión TLS.",
    ),
    "CVE-2013-3587": (
        "BREACH",
        "Igual que CRIME pero aprovechando la compresión HTTP (gzip/deflate) de las respuestas: permite extraer "
        "tokens CSRF u otros secretos reflejados en páginas comprimidas.",
        "Deshabilitar la compresión HTTP en respuestas con secretos, o usar tokens enmascarados y relleno aleatorio.",
    ),
    "CVE-2014-3566": (
        "POODLE",
        "El relleno CBC de SSLv3 no está autenticado; un atacante MitM que fuerce SSLv3 descifra un byte por cada "
        "~256 peticiones (por ejemplo, cookies de sesión).",
        "Deshabilitar SSLv3 y habilitar TLS_FALLBACK_SCSV.",
    ),
    "CVE-2016-2183": _SWEET32,
    "CVE-2016-6329": _SWEET32,
    "CVE-2015-0204": (
        "FREAK",
        "El servidor acepta suites RSA_EXPORT de 512 bits; un atacante MitM fuerza su uso, factoriza la clave "
        "efímera y descifra o manipula la sesión.",
        "Eliminar las suites EXPORT y actualizar la librería TLS.",
    ),
    "CVE-2016-0800": _DROWN,
    "CVE-2016-0703": _DROWN,
    "CVE-2015-4000": (
        "Logjam",
        "Diffie-Hellman con grupos de 512–1024 bits (o grupos comunes precomputables) permite a un atacante "
        "degradar o romper el intercambio de claves y descifrar la sesión.",
        "Usar grupos DH de al menos 2048 bits (mejor ffdhe3072+), preferir ECDHE y eliminar DHE_EXPORT.",
    ),
    "CVE-2011-3389": (
        "BEAST",
        "En TLS 1.0 y SSLv3 el IV de CBC es predecible (el último bloque cifrado), lo que permite a un atacante "
        "con capacidad de inyectar texto elegido recuperar cookies mediante un ataque de texto elegido adaptativo.",
        "Deshabilitar TLS 1.0 y SSLv3; usar TLS 1.2+ con AEAD.",
    ),
    "CVE-2013-0169": (
        "Lucky Thirteen",
        "Diferencias de tiempo en la verificación del MAC de las suites CBC permiten un oráculo de relleno que "
        "recupera texto en claro. La explotación remota es difícil pero viable en redes locales.",
        "Preferir suites AEAD (AES-GCM, ChaCha20-Poly1305) y retirar CBC; mantener la librería TLS actualizada.",
    ),
    "CVE-2014-6321": (
        "Winshock (MS14-066)",
        "Desbordamiento en Microsoft Schannel que permite ejecución remota de código mediante paquetes TLS "
        "manipulados.",
        "Aplicar el parche MS14-066.",
    ),
    "CVE-2013-2566": _RC4,
    "CVE-2015-2808": _RC4,
    "CVE-2023-48795": (
        "Terrapin",
        "Ataque de truncado de prefijo sobre SSH: un atacante MitM elimina mensajes al principio del canal cifrado "
        "cuando se usa ChaCha20-Poly1305 o modos *-etm con CBC, degradando la seguridad de la conexión "
        "(p. ej., desactivando extensiones).",
        "Actualizar a OpenSSH ≥ 9.6 (strict KEX) en servidor y clientes, o deshabilitar chacha20-poly1305 y los MAC EtM.",
    ),
    "CVE-2024-6387": (
        "regreSSHion",
        "Condición de carrera en el manejador de señales de sshd (OpenSSH 8.5p1–9.7p1 en glibc) que permite "
        "ejecución remota de código como root sin autenticar.",
        "Actualizar OpenSSH a 9.8p1 o superior (o al paquete corregido de la distribución); mitigación temporal: LoginGraceTime 0.",
    ),
    "CVE-2025-49812": (
        "Opossum (desincronización en TLS Upgrade)",
        "En servidores que admiten la actualización a TLS mediante la cabecera HTTP Upgrade, un atacante MitM "
        "puede desincronizar las respuestas y secuestrar la sesión HTTP.",
        "Deshabilitar el mecanismo HTTP Upgrade a TLS (SSLEngine optional) y actualizar el servidor web.",
    ),
    "CVE-2016-2107": (
        "Oráculo de relleno AES-NI (OpenSSL)",
        "Un error en la comprobación del relleno CBC de la implementación AES-NI de OpenSSL permite a un MitM "
        "descifrar tráfico.",
        "Actualizar OpenSSL y preferir suites AEAD.",
    ),
    # ---- hallazgos de configuración (ID de testssl / nmap / derivados)
    "cipherlist_NULL": (
        "Suites sin cifrado (NULL)",
        "El servidor acepta suites que no cifran el tráfico: los datos viajan en claro aunque la sesión sea TLS.",
        "Eliminar todas las suites NULL.",
    ),
    "cipherlist_aNULL": (
        "Suites anónimas (sin autenticación)",
        "Se aceptan suites ADH/AECDH que no autentican al servidor: un atacante MitM puede suplantarlo y leer o modificar todo el tráfico.",
        "Eliminar las suites anónimas (aNULL).",
    ),
    "cipherlist_EXPORT": (
        "Suites EXPORT",
        "Suites de 40/56 bits diseñadas para la exportación en los años 90; se rompen en minutos (FREAK, Logjam).",
        "Eliminar las suites EXPORT.",
    ),
    "cipherlist_LOW": (
        "Suites de baja intensidad",
        "Se aceptan suites de 64 bits o menos (DES, RC2), rompibles por fuerza bruta.",
        "Eliminar las suites LOW.",
    ),
    "cipherlist_3DES_IDEA": _SWEET32,
    "cipherlist_OBSOLETED": (
        "Suites obsoletas (CBC / sin AEAD)",
        "Se aceptan suites CBC con SHA-1/SHA-2 que, aunque no estén rotas, son susceptibles a oráculos de relleno y no forman parte de TLS 1.3.",
        "Priorizar AES-GCM / ChaCha20-Poly1305 y retirar progresivamente CBC.",
    ),
    "cipher_order": (
        "Sin orden de cifrado del servidor",
        "El servidor no impone su orden de preferencia de suites, así que un cliente (o un atacante que manipule el ClientHello) puede negociar la suite más débil aceptada.",
        "Configurar el orden de preferencia en el servidor (p. ej. ssl_prefer_server_ciphers on / SSLHonorCipherOrder on).",
    ),
    "FS": (
        "Sin secreto perfecto hacia delante (PFS)",
        "Algunas o todas las sesiones no usan intercambio efímero: si la clave privada se compromete, el tráfico grabado puede descifrarse.",
        "Ofrecer sólo ECDHE/DHE en TLS 1.2 y habilitar TLS 1.3.",
    ),
    "FS_KEMs": (
        "Sin intercambio de claves post-cuántico (KEM)",
        "El servidor no ofrece ningún KEM post-cuántico (ML-KEM). Las sesiones son vulnerables a 'harvest now, decrypt later': un adversario puede grabarlas hoy y descifrarlas cuando exista un ordenador cuántico relevante.",
        "Habilitar el grupo híbrido X25519MLKEM768 (o SecP384r1MLKEM1024 para CNSA 2.0) en TLS 1.3.",
    ),
    "FS_TLS12_sig_algs": (
        "Algoritmos de firma débiles en TLS 1.2",
        "El servidor acepta firmas del handshake con SHA-1 o SHA-224, cuyo uso está desaconsejado.",
        "Restringir las firmas a SHA-256 o superior (preferiblemente SHA-384, RSA-PSS o ECDSA P-384).",
    ),
    "cert_chain_of_trust": (
        "Cadena de confianza no válida",
        "No se puede construir una cadena hasta una CA de confianza (autofirmado, CA interna no distribuida o intermedios ausentes). Los clientes no pueden verificar la identidad del servidor y se facilita el MitM.",
        "Instalar un certificado emitido por una CA de confianza y servir la cadena completa de intermedios.",
    ),
    "cert_trust": (
        "El certificado no coincide con el nombre",
        "El CN/SAN del certificado no incluye el nombre con el que se accede al servicio: los clientes mostrarán errores o, si no validan, aceptarán suplantaciones.",
        "Reemitir el certificado con el nombre correcto en SAN.",
    ),
    "cert_subjectAltName": (
        "Certificado sin SAN",
        "El certificado no incluye la extensión Subject Alternative Name, que los navegadores y clientes modernos exigen para validar el nombre.",
        "Reemitir el certificado con SAN.",
    ),
    "cert_revocation": (
        "Sin información de revocación",
        "El certificado no publica URL de CRL ni de OCSP: si la clave se compromete, los clientes no pueden saber que fue revocado.",
        "Usar certificados de una CA que publique CRL/OCSP y habilitar OCSP stapling.",
    ),
    "cert_signatureAlgorithm": (
        "Algoritmo de firma del certificado débil",
        "El certificado está firmado con un algoritmo débil (MD5/SHA-1) susceptible a colisiones.",
        "Reemitir con SHA-256 o superior (SHA-384 para CNSA).",
    ),
    "cert_keySize": (
        "Clave del certificado demasiado corta",
        "La clave pública del certificado tiene un tamaño inferior al recomendado.",
        "Reemitir con RSA ≥ 3072 o ECDSA P-384 y planificar ML-DSA.",
    ),
    "cert_expirationStatus": (
        "Certificado caducado o próximo a caducar",
        "El certificado ya no es válido o lo dejará de ser pronto; los clientes rechazarán la conexión.",
        "Renovar el certificado y automatizar la renovación.",
    ),
    "cert_extlifeSpan": (
        "Vida útil del certificado excesiva",
        "La validez supera el máximo admitido por el CA/Browser Forum.",
        "Reemitir con una validez conforme.",
    ),
    "HSTS": (
        "HSTS no configurado",
        "Sin Strict-Transport-Security los navegadores pueden ser engañados para conectar por HTTP en claro (SSL stripping).",
        "Añadir la cabecera Strict-Transport-Security con max-age ≥ 1 año.",
    ),
    "secure_renego": (
        "Renegociación insegura",
        "El servidor admite renegociación sin RFC 5746.",
        "Habilitar la renegociación segura.",
    ),
    "fallback_SCSV": (
        "Sin TLS_FALLBACK_SCSV",
        "El servidor no detecta degradaciones forzadas de versión de protocolo.",
        "Habilitar TLS_FALLBACK_SCSV.",
    ),
    "OCSP_stapling": (
        "OCSP stapling no habilitado",
        "Los clientes tienen que consultar a la CA para comprobar la revocación, lo que filtra privacidad y a menudo se omite.",
        "Habilitar OCSP stapling.",
    ),
    "DNS_CAArecord": (
        "Sin registro DNS CAA",
        "No hay registro CAA que limite qué CA pueden emitir certificados para el dominio.",
        "Publicar un registro CAA con las CA autorizadas.",
    ),
    "no-tls13": (
        "TLS 1.3 no ofrecido",
        "Sin TLS 1.3 no se puede negociar el intercambio de claves híbrido ML-KEM, y el servidor sigue dependiendo de suites y mecanismos de TLS 1.2. El aviso NSA PP-26-4956 considera la migración a TLS 1.3 una reducción inmediata del riesgo.",
        "Habilitar TLS 1.3 (y después el grupo X25519MLKEM768).",
    ),
    "cert-expired": (
        "Certificado caducado",
        "El certificado servido ha superado su fecha de validez.",
        "Renovar el certificado de inmediato.",
    ),
    "cert-expiring": (
        "Certificado próximo a caducar",
        "El certificado caduca en menos de 30 días.",
        "Renovar el certificado y automatizar la renovación (ACME).",
    ),
    "cert-selfsigned": (
        "Certificado autofirmado",
        "El certificado no está emitido por una CA reconocida: los clientes no pueden verificar la identidad del servidor sin confiar explícitamente en él.",
        "Usar un certificado de una CA pública o de la PKI corporativa distribuida a los clientes.",
    ),
    "openssh-lt-10": (
        "OpenSSH anterior a 10.0",
        "Las versiones anteriores a 10.0 no activan por defecto el KEX híbrido post-cuántico mlkem768x25519-sha256 que recomienda el aviso de la NSA.",
        "Actualizar a OpenSSH ≥ 10.0 o habilitar mlkem768x25519-sha256 en KexAlgorithms (disponible desde 9.9).",
    ),
    "sshv1": (
        "SSH versión 1",
        "El protocolo SSH-1 tiene fallos de diseño (inserción de datos, CRC-32 compensation attack) y se considera roto.",
        "Deshabilitar SSH-1.",
    ),
    "rdp-native": (
        "RDP con seguridad nativa (sin TLS/NLA)",
        "El servidor admite la capa de seguridad RDP clásica (RC4, sin autenticación del servidor), vulnerable a MitM.",
        "Forzar TLS y NLA (CredSSP) en RDP.",
    ),
    "rdp-weak": (
        "RDP con cifrado débil",
        "El servidor admite niveles de cifrado RDP de 40/56 bits o 'Low'.",
        "Configurar el nivel de cifrado 'High'/FIPS y forzar TLS.",
    ),
    "no-fallback-scsv": (
        "Sin TLS_FALLBACK_SCSV",
        "El servidor no protege contra la degradación forzada de versión de protocolo.",
        "Habilitar TLS_FALLBACK_SCSV.",
    ),
    "ssl-dh-params": (
        "Parámetros Diffie-Hellman débiles o anónimos",
        "nmap detectó grupos DH débiles, comunes o intercambios DH anónimos que permiten romper o suplantar el intercambio de claves (Logjam / MitM).",
        "Usar grupos ffdhe ≥ 3072 bits, preferir ECDHE y eliminar las suites anónimas.",
    ),
    "ssl-known-key": (
        "Clave privada conocida públicamente",
        "El certificado usa una clave incluida en bases de datos públicas de claves comprometidas (por ejemplo, claves por defecto de firmware): cualquiera puede descifrar o suplantar el servicio.",
        "Generar un nuevo par de claves y reemitir el certificado.",
    ),
}

NMAP_WARN_KB = [  # (palabra clave en la advertencia de ssl-enum-ciphers, descripción, remediación)
    ("sweet32", _SWEET32[1], _SWEET32[2]),
    ("rc4", _RC4[1], _RC4[2]),
    ("anonymous", VULN_KB["cipherlist_aNULL"][1], VULN_KB["cipherlist_aNULL"][2]),
    ("export", VULN_KB["cipherlist_EXPORT"][1], VULN_KB["cipherlist_EXPORT"][2]),
    (
        "sha1",
        "Se usa SHA-1 en la firma del certificado o del handshake; SHA-1 es vulnerable a colisiones prácticas.",
        "Usar SHA-256 o superior.",
    ),
    ("forward secrecy", VULN_KB["FS"][1], VULN_KB["FS"][2]),
    (
        "lower strength",
        "El intercambio de claves ofrece menos seguridad que la clave del certificado (p. ej. DH 1024 con RSA 2048), por lo que el eslabón débil es el intercambio.",
        "Usar grupos DH/ECDH de seguridad igual o superior a la del certificado.",
    ),
    ("cbc-mode cipher in sslv3", VULN_KB["CVE-2014-3566"][1], VULN_KB["CVE-2014-3566"][2]),
    ("md5", "Se usa MD5, roto frente a colisiones.", "Eliminar MD5."),
]


def finding_key(f: dict) -> str:
    """ID normalizado de un hallazgo para agrupar el mismo problema en varios endpoints."""
    fid = f["id"]
    if fid.startswith("derived:"):
        return fid
    fid = re.sub(r"[-_](tls1(_\d)?|ssl[23]|tlsv1(_\d)?)$", "", fid, flags=re.I)
    return fid


def describe(key: str, title: str = "", detail: str = "") -> tuple[str, str, str]:
    """Devuelve (nombre, descripción, remediación) para un CVE o ID de hallazgo."""
    if key in VULN_KB:
        return VULN_KB[key]
    base = key.split(":", 1)[-1]
    if base in VULN_KB:
        return VULN_KB[base]
    if key.startswith("ssl-enum-ciphers:"):
        w = key.split(":", 1)[1].lower()
        for kw, desc, rem in NMAP_WARN_KB:
            if kw in w:
                return (title.split(": ", 1)[-1], desc, rem)
        return (
            title.split(": ", 1)[-1],
            f"Advertencia de nmap ssl-enum-ciphers: {title}",
            "Revisar la configuración TLS.",
        )
    if key.startswith("derived:"):
        t = key.split(":", 1)[1]
        for cid, (n, d, r) in VULN_KB.items():
            if cid.startswith("CVE-") and n.split(" ")[0].lower() in t.lower():
                return (t, d, r)
        return (t, "Detectado a partir de la configuración criptográfica ofrecida.", "")
    return (title or key, detail or "", "")


# ===========================================================================
# CVE
# ---------------------------------------------------------------------------
# Inteligencia de CVE: NVD (CVSS y CVE por CPE), CISA KEV y FIRST EPSS; prioridad y correlación
# con los endpoints.
# ===========================================================================


def parse_nvd_item(item: dict) -> dict:
    """Extrae CVSS (v4.0 > v3.1 > v3.0 > v2), descripción, CWE y fecha de un CVE de NVD 2.0."""
    c = item.get("cve", item)
    desc = {d.get("lang"): d.get("value") for d in c.get("descriptions", [])}
    metrics = c.get("metrics", {})
    score = sev = vector = ver = None
    for key, label in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        ms = metrics.get(key) or []
        if not ms:
            continue
        m = next((x for x in ms if x.get("type") == "Primary"), ms[0])
        d = m.get("cvssData", {})
        score, vector, ver = d.get("baseScore"), d.get("vectorString"), label
        sev = d.get("baseSeverity") or m.get("baseSeverity")
        break
    cwes = sorted(
        {
            d.get("value")
            for w in c.get("weaknesses", [])
            for d in w.get("description", [])
            if d.get("value", "").startswith("CWE-")
        }
    )
    return {
        "id": c.get("id"),
        "desc": desc.get("es") or desc.get("en", ""),
        "cvss": score,
        "severity": sev,
        "vector": vector,
        "cvss_version": ver,
        "published": (c.get("published") or "")[:10],
        "cwe": ", ".join(cwes),
        "status": c.get("vulnStatus", ""),
    }


class CVEIntel:
    """Acceso a NVD (por CVE o CPE), al catálogo CISA KEV y a FIRST EPSS, con caché."""

    def __init__(self, http: HTTP, cache: Cache, api_key: str | None, args):
        self.http, self.cache, self.args = http, cache, args
        self.headers = {"apiKey": api_key} if api_key else {}
        # NVD: ~5 peticiones/30 s sin clave; ~50/30 s con clave
        self.rl = RateLimiter(0.7 if api_key else 6.5)
        self.kev = None

    def nvd(self, params) -> dict | None:
        self.rl.wait()
        return self.http.get(NVD_API, params=params, headers=self.headers, timeout=60, phase="NVD")

    def cve(self, cid: str) -> dict:
        hit = self.cache.get("nvd_cve", cid, 24)
        if hit is not None:
            return hit
        data = self.nvd({"cveId": cid})
        vulns = (data or {}).get("vulnerabilities") or []
        res = parse_nvd_item(vulns[0]) if vulns else {"id": cid}
        if data is not None:
            self.cache.set("nvd_cve", cid, res)
        return res

    @staticmethod
    def cpe_candidates(cpe22: str) -> list[tuple[str, str]]:
        if not cpe22.startswith("cpe:/"):
            return []
        parts = cpe22[5:].split(":")
        if len(parts) < 4 or not parts[3]:
            return []
        part, vendor, product, version = parts[:4]
        cands = [("cpeName", f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*")]
        m = re.match(r"^(\d[\w.]*?)([a-z]+\d+)$", version)  # 9.6p1 -> 9.6 + p1
        if m:
            cands.append(("cpeName", f"cpe:2.3:{part}:{vendor}:{product}:{m.group(1)}:{m.group(2)}:*:*:*:*:*:*"))
        base = m.group(1) if m else version
        cands.append(("virtualMatchString", f"cpe:2.3:{part}:{vendor}:{product}:{base}"))
        return cands

    def cves_for_cpe(self, cpe22: str) -> tuple[list[dict], str]:
        hit = self.cache.get("nvd_cpe", cpe22, 24)
        if hit is not None:
            return hit["items"], hit["how"]
        for mode, value in self.cpe_candidates(cpe22):
            items, start = [], 0
            while True:
                data = self.nvd({mode: value, "resultsPerPage": 2000, "startIndex": start})
                if not data:
                    break
                for v in data.get("vulnerabilities", []):
                    items.append(parse_nvd_item(v))
                total = data.get("totalResults", 0)
                start += data.get("resultsPerPage", 0) or 2000
                if start >= total or len(items) >= self.args.nvd_max_per_cpe:
                    break
            if items:
                items = items[: self.args.nvd_max_per_cpe]
                how = f"{mode}={value}"
                self.cache.set("nvd_cpe", cpe22, {"items": items, "how": how})
                for it in items:
                    self.cache.set("nvd_cve", it["id"], it)
                return items, how
        self.cache.set("nvd_cpe", cpe22, {"items": [], "how": "sin coincidencias"})
        return [], "sin coincidencias"

    def load_kev(self) -> dict:
        if self.kev is not None:
            return self.kev
        data = self.cache.get("kev", "feed", 12)
        if data is None:
            data = self.http.get(KEV_URL, timeout=120, phase="KEV")
            if data:
                data = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
                self.cache.set("kev", "feed", data)
        self.kev = data or {}
        note("INFO", "KEV", f"Catálogo CISA KEV: {len(self.kev)} CVE")
        return self.kev

    def epss(self, cves: list[str]) -> dict:
        res, missing = {}, []
        for c in cves:
            hit = self.cache.get("epss", c, 24)
            if hit is not None:
                res[c] = hit
            else:
                missing.append(c)
        for i in range(0, len(missing), 50):
            chunk = missing[i : i + 50]
            data = self.http.get(EPSS_API, params={"cve": ",".join(chunk)}, timeout=60, phase="EPSS")
            got = {
                d["cve"]: {
                    "epss": float(d.get("epss", 0)),
                    "percentile": float(d.get("percentile", 0)),
                    "date": d.get("date", ""),
                }
                for d in (data or {}).get("data", [])
            }
            for c in chunk:
                v = got.get(c, {"epss": None, "percentile": None, "date": ""})
                res[c] = v
                if data is not None:
                    self.cache.set("epss", c, v)
        return res


def priority(cvss, epss, kev: bool) -> str:
    """Prioridad P1–P4 combinando CISA KEV, EPSS y CVSS."""
    if cvss is None and epss is None and not kev:
        return "Sin datos (NVD/EPSS no disponibles)"
    cvss = cvss or 0
    epss = epss or 0
    if kev or epss >= 0.5 or (cvss >= 9 and epss >= 0.1):
        return "P1 · Crítica"
    if cvss >= 7 or epss >= 0.1:
        return "P2 · Alta"
    if cvss >= 4:
        return "P3 · Media"
    return "P4 · Baja"


def correlate_cves(endpoints, intel: CVEIntel | None, args) -> list[dict]:
    """Reúne los CVE de cada endpoint (explícitos y por versión de producto) y los enriquece."""
    pairs = {}  # (ep_key, cve) -> dict
    PROGRESS.start_phase(4, 0)  # se redimensiona si hay CPE que consultar

    def add(ep, cid, origin, conf, evid):
        k = (ep["key"], cid)
        if k not in pairs:
            pairs[k] = {"ep": ep, "cve": cid, "origen": set(), "confianza": conf, "evidencia": set()}
        pairs[k]["origen"].add(origin)
        pairs[k]["evidencia"].add(evid[:180])
        if conf == "Alta":
            pairs[k]["confianza"] = "Alta"

    for ep in endpoints:
        for f in ep["findings"]:
            for c in f["cves"]:
                add(ep, c, f["source"], f["confianza"], f["title"])
    nvd_cache = {}
    if intel and not args.skip_cpe_cves:
        cpes = sorted({c for ep in endpoints for c in ep["cpes"] if CVEIntel.cpe_candidates(c)})
        note("INFO", "NVD", f"Consultando CVE por versión para {len(cpes)} CPE")
        PROGRESS.start_phase(4, len(cpes))
        for cpe in cpes:
            items, how = intel.cves_for_cpe(cpe)
            PROGRESS.advance(f"NVD {cpe}")
            note("INFO", "NVD", f"{cpe}: {len(items)} CVE ({how})")
            for it in items:
                nvd_cache[it["id"]] = it
            for ep in endpoints:
                if cpe in ep["cpes"]:
                    for it in items:
                        conf = "Baja" if how.startswith("virtual") else "Media"
                        add(
                            ep,
                            it["id"],
                            "NVD-CPE",
                            conf,
                            f"{cpe} (banner: {ep['product']} {ep['version']}; verificar backports)",
                        )
    cves = sorted({c for (_, c) in pairs})
    info = {}
    if intel and cves:
        note("INFO", "NVD", f"Enriqueciendo {len(cves)} CVE únicos")
        PROGRESS.start_phase(5, len(cves) + 2)
        for c in cves:
            info[c] = nvd_cache.get(c) or intel.cve(c)
            PROGRESS.advance(f"NVD {c}")
        kev = intel.load_kev()
        PROGRESS.advance("catálogo CISA KEV")
        ep_s = intel.epss(cves)
        PROGRESS.advance("FIRST EPSS")
    else:
        PROGRESS.start_phase(5, 0)
        kev, ep_s = {}, {}
    rows = []
    for (_, cid), p in pairs.items():
        ep = p["ep"]
        n = info.get(cid, {})
        k = kev.get(cid)
        e = ep_s.get(cid, {})
        rows.append(
            {
                "activo": ep["asset"],
                "endpoint": ep["key"],
                "objetivo": ep["target"],
                "ip": ep["ip"],
                "puerto": ep["port"],
                "servicio": f"{ep['service']} {ep['product']} {ep['version']}".strip(),
                "cve": cid,
                "origen": ", ".join(sorted(p["origen"])),
                "confianza": p["confianza"],
                "evidencia": " | ".join(sorted(p["evidencia"]))[:400],
                "cvss": n.get("cvss"),
                "severidad": n.get("severity") or "",
                "cvss_ver": n.get("cvss_version") or "",
                "vector": n.get("vector") or "",
                "epss": e.get("epss"),
                "percentil": e.get("percentile"),
                "kev": "Sí" if k else "No",
                "kev_alta": (k or {}).get("dateAdded", ""),
                "kev_limite": (k or {}).get("dueDate", ""),
                "ransomware": (k or {}).get("knownRansomwareCampaignUse", ""),
                "prioridad": priority(n.get("cvss"), e.get("epss"), bool(k)),
                "descripcion": (n.get("desc") or "")[:600],
                "publicado": n.get("published", ""),
                "cwe": n.get("cwe", ""),
                "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            }
        )
    rows.sort(key=lambda r: (r["prioridad"], -(r["epss"] or 0), -(r["cvss"] or 0)))
    return rows


# ===========================================================================
# CRYPTO
# ---------------------------------------------------------------------------
# Análisis por endpoint: inventario criptográfico, hallazgos derivados, certificados y nivel PQC.
# ===========================================================================

DERIVED_CVES = [
    (lambda ep: "SSLv2" in ep["protocols"], "DROWN (SSLv2 habilitado)", ["CVE-2016-0800"]),
    (lambda ep: "SSLv3" in ep["protocols"], "POODLE (SSLv3 habilitado)", ["CVE-2014-3566"]),
    (
        lambda ep: any(suite_props(n)["enc"] == "RC4" for e in ep["suites"].values() for n in e["names"]),
        "Suites RC4 habilitadas",
        ["CVE-2013-2566", "CVE-2015-2808"],
    ),
    (
        lambda ep: any(suite_props(n)["enc"] == "3DES" for e in ep["suites"].values() for n in e["names"]),
        "SWEET32 (suites 3DES)",
        ["CVE-2016-2183"],
    ),
    (
        lambda ep: any(suite_props(n)["export"] for e in ep["suites"].values() for n in e["names"]),
        "Suites EXPORT (FREAK/Logjam)",
        ["CVE-2015-0204", "CVE-2015-4000"],
    ),
    (lambda ep: any(b <= 1024 for b in ep["dh"]), "Logjam (DH ≤ 1024 bits)", ["CVE-2015-4000"]),
    (
        lambda ep: (
            "TLSv1.0" in ep["protocols"]
            and any(suite_props(n)["mode"] == "CBC" for e in ep["suites"].values() for n in e["names"])
        ),
        "BEAST (TLS 1.0 con CBC)",
        ["CVE-2011-3389"],
    ),
]


def analyze(endpoints: list[dict], args) -> dict:
    """Construye inventario, hallazgos, postura PQC, certificados y SSH de todos los endpoints."""
    inv, findings, posture, certs, ssh_rows = [], [], [], [], []
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    for ep in endpoints:
        if not (ep["tls"] or ep["ssh"]):
            continue
        base = {
            "activo": ep["asset"],
            "endpoint": ep["key"],
            "objetivo": ep["target"],
            "ip": ep["ip"],
            "puerto": ep["port"],
            "servicio": ep["service"] + (f" (STARTTLS {ep['starttls']})" if ep["starttls"] else ""),
        }

        def inv_add(comp, alg, detail, sources, cls, base=base, ep=ep):
            row = dict(base)
            row.update(
                {"componente": comp, "algoritmo": alg, "detalle": detail, "fuentes": ", ".join(sorted(sources)), **cls}
            )
            inv.append(row)
            ep.setdefault("_risks", []).append(cls["riesgo"])

        # PQ probe -> grupos
        for g, ok in ep["pq_probe"].items():
            if ok:
                add_group(ep, g, "openssl-pq", "TLSv1.3")
        for p, e in sorted(ep["protocols"].items()):
            inv_add("Protocolo", p, "", e["sources"], classify_protocol(p))
        for e in ep["suites"].values():
            name = e["iana"] or sorted(e["names"])[0]
            others = ", ".join(sorted(n for n in e["names"] if n != name))
            detail = " / ".join(sorted(x for x in e["protos"] if x))
            inv_add(
                "Suite de cifrado",
                name,
                detail + (f" · {others}" if others else ""),
                e["sources"],
                classify_suite(name),
            )
        for g, e in ep["groups"].items():
            inv_add(
                "Grupo KEX",
                g,
                " / ".join(sorted(x for x in e.get("protos", set()) if x)),
                e["sources"],
                classify_group(g),
            )
        for b, e in sorted(ep["dh"].items()):
            inv_add("Parámetros DH", f"DH {b} bits", "", e["sources"], classify_dh(b))
        cert = merged_cert(ep)
        if cert:
            kt = cert.get("key_type", "")
            kb = cert.get("key_bits")
            inv_add(
                "Clave pública certificado",
                f"{kt} {kb or ''}".strip(),
                cert.get("subject", ""),
                cert["sources"],
                classify_pubkey(kt, kb),
            )
            if cert.get("sig_alg"):
                inv_add(
                    "Firma certificado",
                    cert["sig_alg"],
                    cert.get("subject", ""),
                    cert["sources"],
                    classify_sigalg(cert["sig_alg"]),
                )
            na = parse_dt(cert.get("not_after", ""))
            days = (na - now).days if na else None
            crisk = "OK"
            if days is not None and days < 0:
                crisk = "ALTO"
                add_finding(ep, "derivado", "cert-expired", "Certificado caducado", "ALTO", f"Caducó el {na:%Y-%m-%d}")
            elif days is not None and days < 30:
                crisk = "MEDIO"
                add_finding(
                    ep, "derivado", "cert-expiring", f"Certificado caduca en {days} días", "MEDIO", f"{na:%Y-%m-%d}"
                )
            if cert.get("self_signed"):
                add_finding(ep, "derivado", "cert-selfsigned", "Certificado autofirmado", "MEDIO")
                crisk = worst(crisk, "MEDIO")
            pk = classify_pubkey(kt, kb)
            certs.append(
                {
                    **base,
                    "fuentes": ", ".join(sorted(cert["sources"])),
                    "sujeto": cert.get("subject", ""),
                    "san": cert.get("san", ""),
                    "emisor": cert.get("issuer", ""),
                    "tipo_clave": kt,
                    "bits": kb,
                    "firma": cert.get("sig_alg", ""),
                    "no_antes": cert.get("not_before", ""),
                    "no_despues": cert.get("not_after", ""),
                    "dias_restantes": days,
                    "anio_reemplazo": na.year if na else "",
                    "autofirmado": "Sí" if cert.get("self_signed") else "No",
                    "serie": cert.get("serial", ""),
                    "vuln_cuantica": pk["vuln_cuantica"],
                    "riesgo": worst(crisk, pk["riesgo"], classify_sigalg(cert.get("sig_alg", ""))["riesgo"]),
                }
            )
        # SSH
        if ep["ssh"]:
            algos = ep["ssh_algos"]
            for kind in ("SSH KEX", "SSH clave de host", "SSH cifrado", "SSH MAC"):
                for a in algos.get(kind, []):
                    if kind == "SSH KEX" and (a.startswith("ext-info") or a.startswith("kex-strict")):
                        continue
                    inv_add(kind, a, "", {"nmap"}, classify_ssh(kind, a))
            for hk in ep["ssh_hostkeys"]:
                b = int(hk["bits"]) if str(hk.get("bits", "")).isdigit() else None
                t = hk["type"]
                cls = classify_pubkey("rsa" if "rsa" in t else "ec" if "ecdsa" in t else t, b)
                inv_add(
                    "SSH clave de host (tamaño)", f"{t} {b or ''}".strip(), hk.get("fingerprint", ""), {"nmap"}, cls
                )
            kex = algos.get("SSH KEX", [])
            weak_cbc_etm = any("chacha20" in c for c in algos.get("SSH cifrado", [])) or any(
                m.endswith("-etm@openssh.com") for m in algos.get("SSH MAC", [])
            )
            if kex and weak_cbc_etm and "kex-strict-s-v00@openssh.com" not in kex:
                add_finding(
                    ep,
                    "derivado",
                    "terrapin",
                    "Terrapin: ChaCha20/EtM sin 'strict KEX'",
                    "MEDIO",
                    "Actualizar OpenSSH ≥ 9.6 o deshabilitar chacha20/EtM",
                    ["CVE-2023-48795"],
                    "Media",
                )
            if ep["product"].lower().startswith("openssh"):
                m = re.match(r"(\d+)\.(\d+)", ep["version"] or "")
                if m and (int(m.group(1)), int(m.group(2))) < (10, 0):
                    add_finding(
                        ep,
                        "derivado",
                        "openssh-lt-10",
                        f"OpenSSH {ep['version']} < 10.0 (ML-KEM híbrido no activo por defecto)",
                        "BAJO",
                        "El aviso NSA recomienda OpenSSH ≥ 10.0",
                    )
            ssh_rows.append(
                {
                    **base,
                    "producto": f"{ep['product']} {ep['version']}".strip(),
                    **{
                        k: ", ".join(algos.get(k, []))
                        for k in ("SSH KEX", "SSH clave de host", "SSH cifrado", "SSH MAC")
                    },
                    "claves_host": ", ".join(f"{h['type']} {h.get('bits') or ''}".strip() for h in ep["ssh_hostkeys"]),
                }
            )
        # Hallazgos derivados de configuración TLS
        if ep["tls"] and ep["protocols"]:
            have_cves = {c for f in ep["findings"] for c in f["cves"]}
            for cond, title, cves in DERIVED_CVES:
                try:
                    if cond(ep) and not set(cves) <= have_cves:
                        add_finding(
                            ep,
                            "derivado",
                            f"derived:{title}",
                            title,
                            "CRÍTICO" if "SSLv2" in title or "SSLv3" in title or "RC4" in title else "ALTO",
                            "Detectado por la configuración ofrecida",
                            cves,
                            "Media",
                        )
                except Exception:
                    pass
            if "TLSv1.3" not in ep["protocols"]:
                add_finding(
                    ep,
                    "derivado",
                    "no-tls13",
                    "TLS 1.3 no ofrecido: imposible negociar KEX híbrido ML-KEM",
                    "ALTO",
                    "Aviso NSA PP-26-4956: migrar servidores TLS a 1.3",
                )
        # Postura PQC por endpoint
        lvl, action, pqh, mlkem1024 = endpoint_level(ep)
        if lvl is None:
            continue
        ep["_level"] = lvl
        ep["_action"] = action
        risks = ep.get("_risks", []) + [f["risk"] for f in ep["findings"]]
        cert = merged_cert(ep) or {}
        posture.append(
            {
                **base,
                "producto": f"{ep['product']} {ep['version']}".strip(),
                "tipo": "SSH" if ep["ssh"] and not ep["tls"] else ("STARTTLS" if ep["starttls"] else "TLS"),
                "protocolos": ", ".join(sorted(ep["protocols"])) if ep["tls"] else "SSH-2",
                "tls13": ("Sí" if "TLSv1.3" in ep["protocols"] else "No") if ep["tls"] else "N/A",
                "pq_hibrido": "Sí" if pqh else "No",
                "mlkem1024": "Sí" if mlkem1024 else "No",
                "grupos": ", ".join(sorted(ep["groups"]))
                if ep["tls"]
                else ", ".join(
                    a for a in ep["ssh_algos"].get("SSH KEX", []) if not a.startswith(("ext-info", "kex-strict"))
                ),
                "clave_cert": f"{cert.get('key_type', '')} {cert.get('key_bits') or ''}".strip(),
                "firma_cert": cert.get("sig_alg", ""),
                "caducidad": cert.get("not_after", ""),
                "nota_testssl": ep["grades"].get("testssl", ""),
                "nota_nmap": ep["grades"].get("nmap", ""),
                "peor_riesgo": worst(*risks),
                "n_hallazgos": len(ep["findings"]),
                "nivel_pqc": PQC_LEVELS[lvl],
                "accion": action,
            }
        )
        for f in ep["findings"]:
            findings.append(
                {
                    **base,
                    "fuente": f["source"],
                    "id": f["id"],
                    "hallazgo": f["title"],
                    "riesgo": f["risk"],
                    "cves": ", ".join(f["cves"]),
                    "detalle": f["detail"][:500],
                }
            )
    return {"inventory": inv, "findings": findings, "posture": posture, "certs": certs, "ssh": ssh_rows}


def endpoint_level(ep):
    """Calcula el nivel PQC (0–4) de un endpoint y la acción prioritaria."""
    if ep["tls"] and ep["protocols"]:
        protos = set(ep["protocols"])
        broken = protos & {"SSLv2", "SSLv3"} or any(
            classify_suite(e["iana"] or sorted(e["names"])[0])["riesgo"] == "CRÍTICO" for e in ep["suites"].values()
        )
        pqh = any("mlkem" in g.lower() for g in ep["groups"])
        m1024 = any("mlkem1024" in g.lower() for g in ep["groups"])
        aes256 = any(
            (e["iana"] or "").upper() == "TLS_AES_256_GCM_SHA384"
            or "TLS_AES_256_GCM_SHA384" in {n.upper() for n in e["names"]}
            for e in ep["suites"].values()
        )
        if broken:
            return 0, "Deshabilitar de inmediato protocolos/suites rotos (SSLv2/3, RC4, NULL, EXPORT, anon)", pqh, m1024
        if "TLSv1.3" not in protos:
            return 1, "Habilitar TLS 1.3 y retirar TLS 1.0/1.1 (requisito para ML-KEM híbrido)", pqh, m1024
        if not pqh:
            return 2, "Habilitar el grupo híbrido X25519MLKEM768 en TLS 1.3 (RFC 10024)", pqh, m1024
        if not (m1024 and aes256):
            return (
                3,
                (
                    "Correcto frente a HNDL. Para CNSA 2.0: SecP384r1MLKEM1024 + AES-256; "
                    "planificar certificados ML-DSA (antes del 31/12/2031)"
                ),
                pqh,
                m1024,
            )
        return 4, "Mantener. Pendiente: migración de firmas/certificados a ML-DSA", pqh, m1024
    if ep["ssh"] and ep["ssh_algos"]:
        kex = ep["ssh_algos"].get("SSH KEX", [])
        risks = [
            classify_ssh(k, a)["riesgo"]
            for k in ("SSH KEX", "SSH clave de host", "SSH cifrado", "SSH MAC")
            for a in ep["ssh_algos"].get(k, [])
            if not a.startswith(("ext-info", "kex-strict"))
        ]
        pqh = any(a.startswith(("mlkem", "sntrup")) for a in kex)
        if "CRÍTICO" in risks:
            return 0, "Deshabilitar algoritmos SSH rotos (group1-sha1, ssh-dss, arcfour, MD5...)", pqh, False
        if "ALTO" in risks:
            return 1, "Retirar algoritmos SHA-1/CBC/3DES de sshd_config", pqh, False
        if not pqh:
            return 2, "Actualizar a OpenSSH ≥ 10.0 (mlkem768x25519-sha256 por defecto)", pqh, False
        if not any(a.startswith("mlkem") for a in kex):
            return 3, "Preferir mlkem768x25519-sha256 sobre sntrup761 (estándar NIST)", pqh, False
        return 3, "KEX PQ activo. Pendiente: claves de host ML-DSA cuando estén disponibles", pqh, False
    return None, "", False, False


# ===========================================================================
# VULNS
# ---------------------------------------------------------------------------
# Agrupación de vulnerabilidades (CVE y configuración) y relación activo-vulnerabilidad.
# ===========================================================================


def enrich_and_group(data: dict) -> None:
    """Añade nombre/descripción/remediación a CVE y hallazgos y construye la tabla agrupada
    de vulnerabilidades con todos los activos y endpoints afectados."""
    for r in data.get("cves", []):
        n, d, rem = VULN_KB.get(r["cve"], ("", "", ""))
        nvd = r.get("descripcion") or ""
        r["descripcion_nvd"] = nvd
        r["nombre"] = n
        r["descripcion"] = (
            d or nvd or "Descripción no disponible (NVD no accesible en esta ejecución); consulte el enlace NVD."
        )
        r["remediacion"] = (
            rem or "Aplicar la actualización o configuración indicada por el fabricante (ver referencias en NVD)."
        )
    for f in data.get("findings", []):
        n, d, rem = describe(finding_key(f), f["hallazgo"], f.get("detalle", ""))
        f["nombre"] = n
        f["descripcion"] = d
        f["remediacion"] = rem

    groups: dict[tuple, dict] = {}

    def g(key, **init):
        if key not in groups:
            groups[key] = {"activo": [], "endpoint": [], "fuentes": set(), "servicios": set(), "evidencia": [], **init}
        return groups[key]

    pairs: dict[tuple, dict] = {}  # (vulnerabilidad, activo) -> endpoints / evidencia / servicios

    def pair(key, row, evid):
        for a in split_list(row["activo"]):
            p = pairs.setdefault((key, a), {"ep": [], "ev": [], "sv": set()})
            p["ep"] += split_list(row["endpoint"])
            p["ev"].append(evid)
            p["sv"].add(row["servicio"])

    pr_to_risk = {"P1": "CRÍTICO", "P2": "ALTO", "P3": "MEDIO", "P4": "BAJO"}
    find_risk = {}  # riesgo de los hallazgos que aportan un CVE (si NVD/EPSS no están disponibles)
    for f in data.get("findings", []):
        for c in f["cves"].split(", ") if f.get("cves") else []:
            find_risk[c] = worst(find_risk.get(c, ""), f["riesgo"])
    for r in data.get("cves", []):
        x = g(
            ("CVE", r["cve"]),
            tipo="CVE",
            id=r["cve"],
            nombre=r["nombre"],
            descripcion=r["descripcion"],
            descripcion_nvd=r["descripcion_nvd"],
            remediacion=r["remediacion"],
            cvss=r["cvss"],
            severidad=r["severidad"],
            epss=r["epss"],
            percentil=r["percentil"],
            kev=r["kev"],
            kev_limite=r["kev_limite"],
            ransomware=r["ransomware"],
            cwe=r["cwe"],
            prioridad=r["prioridad"],
            confianza=r["confianza"],
            url=r["url"],
            riesgo="",
        )
        x["fuentes"].update(r["origen"].split(", "))
        x["servicios"].add(r["servicio"])
        if r["confianza"] == "Alta":
            x["confianza"] = "Alta"
        x["evidencia"].append(r["evidencia"])
        pair(("CVE", r["cve"]), r, f"{r['endpoint']}: {r['evidencia']}")
        x["activo"] += split_list(r["activo"])
        x["endpoint"] += split_list(r["endpoint"])
    for x in groups.values():
        p = x["prioridad"][:2]
        x["riesgo"] = pr_to_risk.get(p) or find_risk.get(x["id"], "") or "INFO"
    for f in data.get("findings", []):
        if f.get("cves"):
            continue  # ya representado por su CVE
        k = finding_key(f)
        x = g(
            ("CFG", k),
            tipo="Configuración",
            id=k.replace("derived:", ""),
            nombre=f["nombre"],
            descripcion=f["descripcion"],
            descripcion_nvd="",
            remediacion=f["remediacion"],
            cvss=None,
            severidad="",
            epss=None,
            percentil=None,
            kev="",
            kev_limite="",
            ransomware="",
            cwe="",
            prioridad="",
            confianza="",
            url="",
            riesgo=f["riesgo"],
        )
        x["riesgo"] = worst(x["riesgo"], f["riesgo"])
        x["fuentes"].add(f["fuente"])
        x["servicios"].add(f["servicio"])
        x["evidencia"].append(f"{f['endpoint']}: {f['hallazgo']}")
        pair(("CFG", k), f, f"{f['endpoint']}: {f['hallazgo']}")
        x["activo"] += split_list(f["activo"])
        x["endpoint"] += split_list(f["endpoint"])
    rows = []
    for gk, x in groups.items():
        acts = list(dict.fromkeys(x["activo"]))
        eps = list(dict.fromkeys(x["endpoint"]))
        ev = list(dict.fromkeys(x["evidencia"]))
        rows.append(
            {
                **x,
                "activo": LIST_SEP.join(acts),
                "endpoint": LIST_SEP.join(eps),
                "n_activos": len(acts),
                "n_endpoints": len(eps),
                "fuentes": ", ".join(sorted(s for s in x["fuentes"] if s)),
                "servicios": ", ".join(sorted(s for s in x["servicios"] if s)),
                "evidencia": " | ".join(ev[:5]) + (f" | (+{len(ev) - 5} más)" if len(ev) > 5 else ""),
                "_gkey": gk,
            }
        )
    rows.sort(
        key=lambda r: (
            -RISK_ORDER.get(r["riesgo"], 0),
            r["tipo"] != "CVE",
            -(r["epss"] or 0),
            -r["n_endpoints"],
            r["id"],
        )
    )
    data["vulns"] = rows
    data["_pairs"] = pairs


def build_pairs(data: dict) -> None:
    """Relación activo–vulnerabilidad (una fila por par) para las vistas 'Por activo' y
    'Por vulnerabilidad'. Los activos sin vulnerabilidades aparecen en la vista por activo."""
    vulns = {v["_gkey"]: v for v in data.get("vulns", [])}
    assets = {a["activo"]: a for a in data.get("assets", [])}
    per_asset: dict[str, list] = {}
    for (gk, a), p in data.get("_pairs", {}).items():
        v = vulns[gk]
        ev = list(dict.fromkeys(p["ev"]))
        per_asset.setdefault(a, []).append(
            {
                "riesgo": v["riesgo"],
                "tipo": v["tipo"],
                "vuln_id": v["id"],
                "nombre": v["nombre"],
                "descripcion": v["descripcion"],
                "remediacion": v["remediacion"],
                "descripcion_nvd": v["descripcion_nvd"],
                "prioridad": v["prioridad"],
                "cvss": v["cvss"],
                "severidad": v["severidad"],
                "epss": v["epss"],
                "percentil": v["percentil"],
                "kev": v["kev"],
                "kev_limite": v["kev_limite"],
                "ransomware": v["ransomware"],
                "cwe": v["cwe"],
                "confianza": v["confianza"],
                "url": v["url"],
                "n_activos": v["n_activos"],
                "n_endpoints_vuln": v["n_endpoints"],
                "endpoint": LIST_SEP.join(dict.fromkeys(p["ep"])),
                "servicios": ", ".join(sorted(x for x in p["sv"] if x)),
                "evidencia": " | ".join(ev[:4]) + (f" | (+{len(ev) - 4} más)" if len(ev) > 4 else ""),
            }
        )
    by_asset = []
    for name, a in assets.items():
        base = {
            "activo": name,
            "tipo_activo": a["tipo"],
            "n_endpoints_activo": a["n_endpoints"],
            "peor_riesgo": a["peor_riesgo"],
            "nivel_min": a["nivel_min"],
        }
        rows = per_asset.get(name, [])
        base["n_vulns_activo"] = len(rows)
        if not rows:
            by_asset.append(
                {
                    **base,
                    "riesgo": "",
                    "tipo": "",
                    "vuln_id": "",
                    "nombre": "Sin vulnerabilidades detectadas"
                    if a["n_endpoints"]
                    else "Sin servicios abiertos / sin respuesta",
                    "endpoint": "",
                }
            )
        for r in rows:
            by_asset.append({**base, **r})
    by_asset.sort(
        key=lambda r: (
            -RISK_ORDER.get(r["peor_riesgo"], -1),
            r["activo"],
            -RISK_ORDER.get(r["riesgo"], -1),
            r["vuln_id"],
        )
    )
    data["by_asset"] = by_asset
    data["by_vuln"] = sorted(
        [r for r in by_asset if r["vuln_id"]],
        key=lambda r: (
            -RISK_ORDER.get(r["riesgo"], -1),
            r["tipo"] != "CVE",
            -(r.get("epss") or 0),
            r["vuln_id"],
            r["activo"],
        ),
    )


# ===========================================================================
# VIEWS
# ---------------------------------------------------------------------------
# Vistas por activo: resumen, detalle en formato largo y evidencia en bruto; JSON de endpoints
# para la ficha del informe HTML.
# ===========================================================================


def build_views(endpoints: list[dict], assets: list[dict], data: dict) -> dict:
    """Añade a `data` las tablas por activo (assets, detail, testssl_full, nse) y devuelve
    el JSON de endpoints que usa la vista de detalle del HTML."""
    by_ep: dict[str, dict[str, list]] = {}
    for key in ("posture", "inventory", "findings", "cves", "certs", "ssh", "crtsh"):
        for r in data.get(key, []):
            for e in split_list(r.get("endpoint")):
                by_ep.setdefault(e, {}).setdefault(key, []).append(r)

    testssl_rows, nse_rows = [], []
    for ep in endpoints:
        base = {"activo": ep["asset"], "endpoint": ep["key"], "ip": ep["ip"], "puerto": ep["port"]}
        for it in ep.get("testssl_items", []):
            sev = (it.get("severity") or "").upper()
            fin = it.get("finding") or ""
            if it.get("id") == "cert" or fin.startswith("-----BEGIN"):
                fin = "(certificado PEM omitido; ver evidencia JSON)"
            testssl_rows.append(
                {
                    **base,
                    "id": it.get("id", ""),
                    "severidad": sev,
                    "riesgo": SEV_ALL.get(sev, "INFO"),
                    "cve": it.get("cve", ""),
                    "cwe": it.get("cwe", ""),
                    "hallazgo": fin,
                }
            )
        for sid, sc in sorted(ep["scripts"].items()):
            nse_rows.append({**base, "script": sid, "salida": (sc.get("output") or "").strip()})
    data["testssl_full"] = testssl_rows
    data["nse"] = nse_rows
    for r in testssl_rows:
        by_ep.setdefault(r["endpoint"], {}).setdefault("testssl_full", []).append(r)
    for r in nse_rows:
        by_ep.setdefault(r["endpoint"], {}).setdefault("nse", []).append(r)

    def ep_worst(ep):
        rows = by_ep.get(ep["key"], {})
        risks = [r["riesgo"] for r in rows.get("findings", []) + rows.get("inventory", [])]
        pr = [r["prioridad"] for r in rows.get("cves", []) if r["prioridad"][:1] == "P"]
        mapped = {"P1": "CRÍTICO", "P2": "ALTO", "P3": "MEDIO", "P4": "BAJO"}
        return worst(*(risks + [mapped[p[:2]] for p in pr])) if (risks or pr) else ""

    # ---- resumen por activo
    asset_rows = []
    for a in assets:
        eps = [e for e in endpoints if a["raw"] in e["assets"]]
        rows = {
            k: [r for e in eps for r in by_ep.get(e["key"], {}).get(k, [])]
            for k in ("findings", "cves", "certs", "crtsh", "inventory")
        }
        crt = [r for r in data.get("crtsh", []) if a["raw"] in split_list(r.get("activo"))]
        cnt = {k: sum(r["riesgo"] == k for r in rows["findings"]) for k in ("CRÍTICO", "ALTO", "MEDIO", "BAJO")}
        levels = [e["_level"] for e in eps if e["_level"] is not None]
        exp = 0
        for c in rows["certs"]:
            d = c.get("dias_restantes")
            if isinstance(d, int) and d < 30:
                exp += 1
        ew = [ep_worst(e) for e in eps]
        asset_rows.append(
            {
                "activo": a["raw"],
                "tipo": {"dns": "Nombre DNS", "ip": "IP", "cidr": "Rango CIDR"}.get(a["kind"], a["kind"]),
                "estado": "Con servicios" if eps else "Sin servicios abiertos / sin respuesta",
                "n_endpoints": len(eps),
                "n_tls": sum(e["tls"] for e in eps),
                "n_ssh": sum(e["ssh"] for e in eps),
                "peor_riesgo": worst(*[w for w in ew if w]) if any(ew) else "",
                "nivel_min": PQC_LEVELS[min(levels)] if levels else "",
                "n_criticos": cnt["CRÍTICO"],
                "n_altos": cnt["ALTO"],
                "n_medios": cnt["MEDIO"],
                "n_bajos": cnt["BAJO"],
                "n_cves": len({r["cve"] for r in rows["cves"]}),
                "n_kev": len({r["cve"] for r in rows["cves"] if r["kev"] == "Sí"}),
                "epss_max": max([r["epss"] for r in rows["cves"] if r["epss"] is not None], default=None),
                "certs_caducan": exp,
                "n_crtsh": len(crt),
                "endpoint": LIST_SEP.join(e["key"] for e in eps),
            }
        )
    data["assets"] = asset_rows

    # ---- detalle en formato largo (filtrable por activo / endpoint / sección)
    detail = []

    def add(ep_or_asset, seccion, elemento, valor="", riesgo="", fuente="", extra="", kind=""):
        if isinstance(ep_or_asset, dict) and "key" in ep_or_asset:
            b = {
                "endpoint": ep_or_asset["key"],
                "activo": ep_or_asset["asset"],
                "ip": ep_or_asset["ip"],
                "puerto": ep_or_asset["port"],
            }
        else:
            b = {"endpoint": "", "activo": ep_or_asset, "ip": "", "puerto": ""}
        detail.append(
            {
                **b,
                "seccion": seccion,
                "elemento": elemento,
                "valor": valor,
                "riesgo": riesgo,
                "fuente": fuente,
                "extra": extra,
                "_kind": kind,
            }
        )

    for a, ar in zip(assets, asset_rows, strict=True):
        add(
            a["raw"],
            "ACTIVO",
            a["raw"],
            f"{ar['tipo']} · {ar['n_endpoints']} endpoints ({ar['n_tls']} TLS, {ar['n_ssh']} SSH) · "
            f"{ar['nivel_min'] or 'sin nivel PQC'}",
            ar["peor_riesgo"],
            "",
            f"Hallazgos C/A/M/B: {ar['n_criticos']}/{ar['n_altos']}/{ar['n_medios']}/"
            f"{ar['n_bajos']} · CVE: {ar['n_cves']} (KEV {ar['n_kev']})",
            kind="asset",
        )
        eps = [e for e in endpoints if a["raw"] in e["assets"]]
        if not eps:
            add(a["raw"], "General", "Estado", "Sin servicios abiertos en los puertos analizados o host sin respuesta")
        for ep in eps:
            rows = by_ep.get(ep["key"], {})
            post = (rows.get("posture") or [{}])[0]
            add(
                ep,
                "ENDPOINT",
                ep["key"],
                f"{ep['service']} {ep['product']} {ep['version']}".strip()
                + (f" · {post.get('nivel_pqc')}" if post.get("nivel_pqc") else ""),
                ep_worst(ep),
                "",
                ep.get("_action", ""),
                kind="ep",
            )
            gen = [
                ("IP", ep["ip"]),
                ("Hostname", ep["hostname"]),
                ("Puerto / protocolo", f"{ep['port']}/{ep['proto']}"),
                ("Servicio", ep["service"]),
                ("Producto", ep["product"]),
                ("Versión", ep["version"]),
                ("Información adicional", ep["extrainfo"]),
                ("CPE", ", ".join(ep["cpes"])),
                (
                    "Tipo criptográfico",
                    "TLS" + (f" (STARTTLS {ep['starttls']})" if ep["starttls"] else "")
                    if ep["tls"]
                    else ("SSH" if ep["ssh"] else "Sin cifrado detectado"),
                ),
                ("Nivel PQC", post.get("nivel_pqc", "")),
                ("Acción prioritaria", ep.get("_action", "")),
                ("Nota testssl", ep["grades"].get("testssl", "")),
                ("Nota nmap (ssl-enum-ciphers)", ep["grades"].get("nmap", "")),
                ("KEM post-cuántico (testssl)", ep["grades"].get("testssl_kem", "")),
                ("Sonda ML-KEM (OpenSSL)", ", ".join(f"{g}: {'Sí' if v else 'No'}" for g, v in ep["pq_probe"].items())),
                ("Evidencias en bruto", " ; ".join(ep["raw_files"])),
            ]
            for k, v in gen:
                if v not in ("", None):
                    add(ep, "General", k, v)
            for r in rows.get("inventory", []):
                add(
                    ep,
                    r["componente"],
                    r["algoritmo"],
                    r["clasificacion"] + (f" · {r['detalle']}" if r.get("detalle") else ""),
                    r["riesgo"],
                    r["fuentes"],
                    f"Vulnerable cuántico: {r['vuln_cuantica']} · CNSA 2.0: {r['cnsa2']} · {r['recomendacion']}"
                    + (f" · Plazo: {r['plazo']}" if r.get("plazo") else ""),
                )
            for c in rows.get("certs", []):
                for k, lbl in (
                    ("sujeto", "Sujeto"),
                    ("san", "SAN"),
                    ("emisor", "Emisor"),
                    ("tipo_clave", "Tipo de clave"),
                    ("bits", "Bits"),
                    ("firma", "Firma"),
                    ("no_antes", "Válido desde"),
                    ("no_despues", "Válido hasta"),
                    ("dias_restantes", "Días restantes"),
                    ("autofirmado", "Autofirmado"),
                    ("serie", "Nº serie"),
                ):
                    if c.get(k) not in ("", None):
                        add(
                            ep,
                            "Certificado",
                            lbl,
                            c[k],
                            c["riesgo"] if k in ("tipo_clave", "no_despues") else "",
                            c["fuentes"],
                        )
            for c in ep["certs"]:
                add(
                    ep,
                    "Certificado por fuente",
                    c.get("source", ""),
                    " · ".join(
                        str(x)
                        for x in (
                            c.get("subject"),
                            f"{c.get('key_type', '')} {c.get('key_bits') or ''}".strip(),
                            c.get("sig_alg"),
                            c.get("not_after"),
                            c.get("issuer"),
                        )
                        if x
                    ),
                )
            for hk in ep["ssh_hostkeys"]:
                add(
                    ep,
                    "SSH clave de host (huella)",
                    f"{hk['type']} {hk.get('bits') or ''}".strip(),
                    hk.get("fingerprint", ""),
                )
            for f in rows.get("findings", []):
                add(
                    ep,
                    "Hallazgo",
                    f["hallazgo"],
                    (f["descripcion"] + " · " if f.get("descripcion") else "") + f"Evidencia: {f['detalle']}",
                    f["riesgo"],
                    f["fuente"],
                    " · ".join(
                        x
                        for x in (
                            f"Remediación: {f['remediacion']}" if f.get("remediacion") else "",
                            f"CVE: {f['cves']}" if f.get("cves") else "",
                        )
                        if x
                    ),
                )
            for c in rows.get("cves", []):
                add(
                    ep,
                    "CVE",
                    f"{c['cve']} {c['nombre']}".strip(),
                    c["descripcion"] + f" · Remediación: {c['remediacion']}",
                    c["prioridad"],
                    c["origen"],
                    f"CVSS {c['cvss'] if c['cvss'] is not None else '—'} {c['severidad']} · "
                    f"EPSS {c['epss'] if c['epss'] is not None else '—'} · KEV {c['kev']}"
                    + (f" (límite {c['kev_limite']})" if c.get("kev_limite") else "")
                    + f" · Confianza {c['confianza']}",
                )
            for c in rows.get("crtsh", []):
                add(
                    ep,
                    "crt.sh",
                    f"#{c['crt_id']} {c['common_name']}",
                    f"{c['issuer']} · {c['not_before']} → {c['not_after']} · {c['estado']}",
                    c.get("riesgo", ""),
                    "crt.sh",
                    " ".join(str(x) for x in (c.get("key_type"), c.get("key_bits"), c.get("sig_alg")) if x),
                )
            for r in rows.get("nse", []):
                add(ep, "NSE", r["script"], r["salida"], "", "nmap")
            for r in rows.get("testssl_full", []):
                add(ep, "testssl", r["id"], r["hallazgo"], r["riesgo"], "testssl", r["cve"])
    data["detail"] = detail

    # ---- JSON de endpoints para la vista de detalle del HTML
    eps_json = {}
    for ep in endpoints:
        post = (by_ep.get(ep["key"], {}).get("posture") or [{}])[0]
        eps_json[ep["key"]] = {
            "id": ep["key"],
            "asset": ep["asset"],
            "target": ep["target"],
            "ip": ep["ip"],
            "hostname": ep["hostname"],
            "port": ep["port"],
            "proto": ep["proto"],
            "service": ep["service"],
            "product": ep["product"],
            "version": ep["version"],
            "extrainfo": ep["extrainfo"],
            "cpes": ep["cpes"],
            "tls": ep["tls"],
            "ssh": ep["ssh"],
            "starttls": ep["starttls"],
            "worst": ep_worst(ep),
            "level": ep["_level"],
            "level_label": post.get("nivel_pqc", ""),
            "action": ep.get("_action", ""),
            "grades": ep["grades"],
            "pq_probe": ep["pq_probe"],
            "raw_files": ep["raw_files"],
            "certs_src": [{k: v for k, v in c.items() if k != "trust"} for c in ep["certs"]],
            "ssh_hostkeys": ep["ssh_hostkeys"],
        }
    return eps_json


# ===========================================================================
# COLUMNS
# ---------------------------------------------------------------------------
# Definición de columnas, hojas, pestañas y colores de los informes.
# ===========================================================================

COLS = {
    "by_asset": [
        ("activo", "Activo"),
        ("tipo_activo", "Tipo activo"),
        ("n_endpoints_activo", "Endpoints activo"),
        ("peor_riesgo", "Peor riesgo activo"),
        ("nivel_min", "Peor nivel PQC"),
        ("n_vulns_activo", "Nº vulns. activo"),
        ("riesgo", "Riesgo vuln."),
        ("tipo", "Tipo vuln."),
        ("vuln_id", "CVE / ID"),
        ("nombre", "Vulnerabilidad"),
        ("endpoint", "Endpoints afectados del activo"),
        ("servicios", "Servicios"),
        ("prioridad", "Prioridad"),
        ("cvss", "CVSS"),
        ("epss", "EPSS"),
        ("percentil", "Percentil EPSS"),
        ("kev", "CISA KEV"),
        ("kev_limite", "KEV fecha límite"),
        ("cwe", "CWE"),
        ("n_activos", "Total activos afectados"),
        ("descripcion", "Descripción"),
        ("remediacion", "Remediación"),
        ("evidencia", "Evidencia"),
        ("url", "NVD"),
    ],
    "by_vuln": [
        ("riesgo", "Riesgo"),
        ("tipo", "Tipo"),
        ("vuln_id", "CVE / ID"),
        ("nombre", "Vulnerabilidad"),
        ("n_activos", "Nº activos afectados"),
        ("n_endpoints_vuln", "Nº endpoints afectados"),
        ("prioridad", "Prioridad"),
        ("cvss", "CVSS"),
        ("epss", "EPSS"),
        ("percentil", "Percentil EPSS"),
        ("kev", "CISA KEV"),
        ("kev_limite", "KEV fecha límite"),
        ("ransomware", "Uso ransomware"),
        ("cwe", "CWE"),
        ("activo", "Activo afectado"),
        ("peor_riesgo", "Peor riesgo activo"),
        ("nivel_min", "Peor nivel PQC activo"),
        ("endpoint", "Endpoints afectados"),
        ("servicios", "Servicios"),
        ("evidencia", "Evidencia"),
        ("descripcion", "Descripción"),
        ("remediacion", "Remediación"),
        ("descripcion_nvd", "Descripción NVD (oficial)"),
        ("url", "NVD"),
    ],
    "vulns": [
        ("riesgo", "Riesgo"),
        ("tipo", "Tipo"),
        ("id", "CVE / ID"),
        ("nombre", "Nombre"),
        ("descripcion", "Descripción"),
        ("remediacion", "Remediación"),
        ("n_activos", "Nº activos"),
        ("n_endpoints", "Nº endpoints"),
        ("activo", "Activos afectados"),
        ("endpoint", "Endpoints afectados"),
        ("servicios", "Servicios / productos"),
        ("prioridad", "Prioridad"),
        ("cvss", "CVSS"),
        ("severidad", "Severidad"),
        ("epss", "EPSS"),
        ("percentil", "Percentil EPSS"),
        ("kev", "CISA KEV"),
        ("kev_limite", "KEV fecha límite"),
        ("ransomware", "Uso ransomware"),
        ("cwe", "CWE"),
        ("confianza", "Confianza"),
        ("fuentes", "Detectado por"),
        ("evidencia", "Evidencia"),
        ("descripcion_nvd", "Descripción NVD (oficial)"),
        ("url", "NVD"),
    ],
    "assets": [
        ("activo", "Activo"),
        ("tipo", "Tipo"),
        ("estado", "Estado"),
        ("n_endpoints", "Endpoints"),
        ("n_tls", "TLS"),
        ("n_ssh", "SSH"),
        ("peor_riesgo", "Peor riesgo"),
        ("nivel_min", "Peor nivel PQC"),
        ("n_criticos", "Críticos"),
        ("n_altos", "Altos"),
        ("n_medios", "Medios"),
        ("n_bajos", "Bajos"),
        ("n_cves", "CVE"),
        ("n_kev", "CVE en KEV"),
        ("epss_max", "EPSS máx."),
        ("certs_caducan", "Certs. caducados / <30 d"),
        ("n_crtsh", "Certs. en CT"),
        ("endpoint", "Endpoints"),
    ],
    "detail": [
        ("endpoint", "Endpoint"),
        ("activo", "Activo"),
        ("ip", "IP"),
        ("puerto", "Puerto"),
        ("seccion", "Sección"),
        ("elemento", "Elemento"),
        ("valor", "Valor / detalle"),
        ("riesgo", "Riesgo"),
        ("fuente", "Fuente(s)"),
        ("extra", "Información adicional"),
    ],
    "services": [
        ("activo", "Activo"),
        ("endpoint", "Endpoint"),
        ("ip", "IP"),
        ("hostname", "Hostname"),
        ("puerto", "Puerto"),
        ("proto", "Proto"),
        ("servicio", "Servicio"),
        ("producto", "Producto"),
        ("version", "Versión"),
        ("extra", "Info adicional"),
        ("cpes", "CPE"),
        ("tipo", "Cripto"),
        ("nse", "NSE con salida"),
    ],
    "posture": [
        ("activo", "Activo"),
        ("endpoint", "Endpoint"),
        ("ip", "IP"),
        ("puerto", "Puerto"),
        ("servicio", "Servicio"),
        ("producto", "Producto"),
        ("tipo", "Tipo"),
        ("protocolos", "Protocolos"),
        ("tls13", "TLS 1.3"),
        ("pq_hibrido", "KEX híbrido PQ"),
        ("mlkem1024", "ML-KEM-1024"),
        ("grupos", "Grupos / KEX"),
        ("clave_cert", "Clave cert."),
        ("firma_cert", "Firma cert."),
        ("caducidad", "Caducidad"),
        ("nota_testssl", "Nota testssl"),
        ("nota_nmap", "Nota nmap"),
        ("peor_riesgo", "Peor riesgo"),
        ("n_hallazgos", "Hallazgos"),
        ("nivel_pqc", "Nivel PQC"),
        ("accion", "Acción prioritaria"),
    ],
    "inventory": [
        ("activo", "Activo"),
        ("endpoint", "Endpoint"),
        ("ip", "IP"),
        ("puerto", "Puerto"),
        ("servicio", "Servicio"),
        ("componente", "Componente"),
        ("algoritmo", "Algoritmo"),
        ("detalle", "Detalle"),
        ("fuentes", "Fuentes"),
        ("riesgo", "Riesgo"),
        ("clasificacion", "Clasificación"),
        ("vuln_cuantica", "Vulnerable cuántico"),
        ("cnsa2", "CNSA 2.0"),
        ("recomendacion", "Recomendación"),
        ("plazo", "Plazo"),
    ],
    "findings": [
        ("activo", "Activo"),
        ("endpoint", "Endpoint"),
        ("ip", "IP"),
        ("puerto", "Puerto"),
        ("servicio", "Servicio"),
        ("fuente", "Fuente"),
        ("riesgo", "Riesgo"),
        ("hallazgo", "Hallazgo"),
        ("nombre", "Nombre"),
        ("descripcion", "Descripción"),
        ("remediacion", "Remediación"),
        ("cves", "CVE"),
        ("detalle", "Evidencia"),
        ("id", "ID"),
    ],
    "cves": [
        ("prioridad", "Prioridad"),
        ("cve", "CVE"),
        ("nombre", "Nombre"),
        ("descripcion", "Descripción"),
        ("remediacion", "Remediación"),
        ("activo", "Activo"),
        ("endpoint", "Endpoint"),
        ("ip", "IP"),
        ("puerto", "Puerto"),
        ("servicio", "Servicio / producto"),
        ("origen", "Origen"),
        ("confianza", "Confianza"),
        ("cvss", "CVSS"),
        ("severidad", "Severidad"),
        ("cvss_ver", "CVSS v."),
        ("epss", "EPSS"),
        ("percentil", "Percentil EPSS"),
        ("kev", "CISA KEV"),
        ("kev_alta", "KEV alta"),
        ("kev_limite", "KEV fecha límite"),
        ("ransomware", "Uso ransomware"),
        ("cwe", "CWE"),
        ("publicado", "Publicado"),
        ("vector", "Vector"),
        ("descripcion_nvd", "Descripción NVD (oficial)"),
        ("evidencia", "Evidencia"),
        ("url", "NVD"),
    ],
    "certs": [
        ("activo", "Activo"),
        ("endpoint", "Endpoint"),
        ("sujeto", "Sujeto (CN)"),
        ("san", "SAN"),
        ("emisor", "Emisor"),
        ("tipo_clave", "Tipo clave"),
        ("bits", "Bits"),
        ("firma", "Firma"),
        ("no_antes", "Válido desde"),
        ("no_despues", "Válido hasta"),
        ("dias_restantes", "Días restantes"),
        ("anio_reemplazo", "Año de reemplazo"),
        ("autofirmado", "Autofirmado"),
        ("vuln_cuantica", "Vulnerable cuántico"),
        ("riesgo", "Riesgo"),
        ("serie", "Nº serie"),
        ("fuentes", "Fuentes"),
    ],
    "crtsh": [
        ("activo", "Activo"),
        ("endpoint", "Endpoints"),
        ("consulta", "Dominio"),
        ("crt_id", "crt.sh ID"),
        ("estado", "Estado"),
        ("common_name", "CN"),
        ("san", "SAN"),
        ("issuer", "Emisor"),
        ("not_before", "Válido desde"),
        ("not_after", "Válido hasta"),
        ("logged_at", "Registrado en CT"),
        ("key_type", "Tipo clave"),
        ("key_bits", "Bits"),
        ("sig_alg", "Firma"),
        ("riesgo", "Riesgo"),
        ("visto_en_servidor", "Servido en el endpoint"),
        ("serial", "Nº serie"),
    ],
    "ssh": [
        ("activo", "Activo"),
        ("endpoint", "Endpoint"),
        ("ip", "IP"),
        ("puerto", "Puerto"),
        ("producto", "Producto"),
        ("SSH KEX", "KEX"),
        ("SSH clave de host", "Algoritmos clave host"),
        ("claves_host", "Claves de host"),
        ("SSH cifrado", "Cifrados"),
        ("SSH MAC", "MAC"),
    ],
    "testssl_full": [
        ("activo", "Activo"),
        ("endpoint", "Endpoint"),
        ("ip", "IP"),
        ("puerto", "Puerto"),
        ("id", "ID testssl"),
        ("severidad", "Severidad"),
        ("riesgo", "Riesgo"),
        ("cve", "CVE"),
        ("cwe", "CWE"),
        ("hallazgo", "Resultado"),
    ],
    "nse": [
        ("activo", "Activo"),
        ("endpoint", "Endpoint"),
        ("ip", "IP"),
        ("puerto", "Puerto"),
        ("script", "Script NSE"),
        ("salida", "Salida"),
    ],
    "log": [("hora", "Hora"), ("nivel", "Nivel"), ("fase", "Fase"), ("mensaje", "Mensaje")],
}

SHEETS = [
    ("by_asset", "Por_activo"),
    ("by_vuln", "Por_vulnerabilidad"),
    ("vulns", "Catalogo_vulnerabilidades"),
    ("assets", "Resumen_Activos"),
    ("detail", "Detalle_Activos"),
    ("posture", "Postura_PQC"),
    ("findings", "Hallazgos"),
    ("cves", "CVEs"),
    ("inventory", "Inventario_Cripto"),
    ("certs", "Certificados"),
    ("crtsh", "crt.sh"),
    ("ssh", "SSH"),
    ("services", "Activos_Servicios"),
    ("testssl_full", "testssl_completo"),
    ("nse", "NSE_salida"),
    ("log", "Log"),
]

HTML_DATA_EXTRA = ["vulns", "assets", "by_asset"]  # datos para las vistas Por activo / Por vulnerabilidad

HTML_TABS = [
    "posture",
    "findings",
    "cves",
    "inventory",
    "certs",
    "crtsh",
    "ssh",
    "services",
    "testssl_full",
    "nse",
    "log",
]

TITLES = {
    "by_asset": "Por activo",
    "by_vuln": "Por vulnerabilidad",
    "vulns": "Catálogo de vulnerabilidades",
    "assets": "Resumen por activo",
    "detail": "Detalle por activo",
    "posture": "Postura PQC",
    "findings": "Hallazgos",
    "cves": "CVE",
    "inventory": "Inventario cripto",
    "certs": "Certificados",
    "crtsh": "crt.sh (CT)",
    "ssh": "SSH",
    "services": "Servicios",
    "testssl_full": "testssl completo",
    "nse": "Salidas NSE",
    "log": "Log",
}

FILL = {
    "CRÍTICO": ("7F1D1D", "FFFFFF"),
    "ALTO": ("C2410C", "FFFFFF"),
    "MEDIO": ("FACC15", "1F2937"),
    "BAJO": ("BFDBFE", "1E3A8A"),
    "INFO": ("E5E7EB", "374151"),
    "OK": ("BBF7D0", "14532D"),
    "P1": ("7F1D1D", "FFFFFF"),
    "P2": ("C2410C", "FFFFFF"),
    "P3": ("FACC15", "1F2937"),
    "P4": ("BFDBFE", "1E3A8A"),
}

RISK_KEYS = {"riesgo", "peor_riesgo", "prioridad"}


def risk_key(v):
    """Clave de color para un valor de riesgo o prioridad (None si no lo es)."""
    if not isinstance(v, str):
        return None
    if v[:2] in ("P1", "P2", "P3", "P4"):
        return v[:2]
    return v if v in FILL else None


# ===========================================================================
# XLSX
# ---------------------------------------------------------------------------
# Informe XLSX.
# ===========================================================================

ILLEGAL_XLSX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def xv(v):
    """Limpia un valor para Excel (caracteres de control y longitud máxima de celda)."""
    if isinstance(v, str):
        v = ILLEGAL_XLSX.sub(" ", v)
        return v[:32000]
    return v


def write_xlsx(path: Path, data: dict, summary: list[tuple]):
    """Genera el libro XLSX: una hoja por vista, con autofiltro, colores y enlaces internos."""
    from openpyxl.worksheet.hyperlink import Hyperlink

    wb = Workbook()
    ws = wb.active
    ws.title = "Resumen"
    hfill = PatternFill("solid", fgColor="0F172A")
    ws.append(["Inventario criptográfico y preparación post-cuántica"])
    ws["A1"].font = Font(bold=True, size=14)
    for k, v in summary:
        ws.append([xv(k), xv(v)])
    ws.append([])
    ws.append(
        [
            "Navegación",
            "Resumen_Activos: una fila por activo · Detalle_Activos: todo lo obtenido de cada "
            "activo y endpoint (filtrable por Endpoint/Activo/Sección; grupos plegables con +/-) · "
            "los enlaces de las columnas Activo y Endpoint llevan al detalle",
        ]
    )
    for r in ws.iter_rows(min_row=2, max_col=1):
        for c in r:
            c.font = Font(bold=True)
    ws.column_dimensions["A"].width = 42
    ws.column_dimensions["B"].width = 110

    # filas de cabecera en Detalle_Activos para los hipervínculos internos
    det_rows_asset, det_rows_ep = {}, {}
    for i, r in enumerate(data.get("detail", []), start=2):
        if r["_kind"] == "asset":
            det_rows_asset.setdefault(r["activo"], i)
        elif r["_kind"] == "ep":
            det_rows_ep.setdefault(r["endpoint"], i)

    def link(cell, row):
        cell.hyperlink = Hyperlink(ref=cell.coordinate, location=f"'Detalle_Activos'!A{row}", display=str(cell.value))
        cell.font = Font(color="2563EB", underline="single")

    asset_fill = PatternFill("solid", fgColor="0F172A")
    ep_fill = PatternFill("solid", fgColor="CBD5E1")
    for key, title in SHEETS:
        rows = data.get(key, [])
        cols = COLS[key]
        sh = wb.create_sheet(title)
        sh.append([c[1] for c in cols])
        for c in sh[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = hfill
            c.alignment = Alignment(vertical="center", wrap_text=True)
        for r in rows:
            vals = []
            for k, _ in cols:
                v = r.get(k, "")
                if isinstance(v, (set, list, tuple)):
                    v = ", ".join(map(str, v))
                vals.append(xv(v) if v is not None else "")
            sh.append(vals)
        widths = {
            "valor": 90,
            "salida": 110,
            "hallazgo": 60,
            "descripcion": 70,
            "extra": 60,
            "remediacion": 55,
            "descripcion_nvd": 70,
            "evidencia": 60,
        }
        if key == "vulns":
            widths.update({"activo": 40, "endpoint": 40})
        for ci, (k, _) in enumerate(cols, 1):
            letter = get_column_letter(ci)
            maxlen = max([len(str(cols[ci - 1][1]))] + [min(len(str(r.get(k, "") or "")), 60) for r in rows[:500]])
            sh.column_dimensions[letter].width = widths.get(k, max(9, min(60, maxlen + 2)))
            col_cells = sh[letter][1:]
            if k in RISK_KEYS:
                for cell in col_cells:
                    rk = risk_key(cell.value)
                    if rk:
                        bg, fg = FILL[rk]
                        cell.fill = PatternFill("solid", fgColor=bg)
                        cell.font = Font(bold=True, color=fg)
            elif k == "epss" or k == "epss_max":
                for cell in col_cells:
                    cell.number_format = "0.0000"
            elif k == "percentil":
                for cell in col_cells:
                    cell.number_format = "0.0%"
            elif k == "url":
                for cell in col_cells:
                    if cell.value:
                        cell.hyperlink = cell.value
                        cell.style = "Hyperlink"
            elif k in ("valor", "salida", "hallazgo", "descripcion", "remediacion", "descripcion_nvd") or (
                key == "vulns" and k in ("activo", "endpoint")
            ):
                for cell in col_cells:
                    cell.alignment = Alignment(wrap_text=True, vertical="top")
            if key == "vulns" and k in ("activo", "endpoint"):
                for cell in col_cells:  # una línea por activo/endpoint afectado
                    if isinstance(cell.value, str):
                        cell.value = cell.value.replace(LIST_SEP, "\n")
                continue
            if key != "detail" and k == "endpoint":
                for cell in col_cells:
                    eps = split_list(cell.value)
                    if eps and eps[0] in det_rows_ep:
                        link(cell, det_rows_ep[eps[0]])
            if key != "detail" and k == "activo":
                for cell in col_cells:
                    first = split_list(cell.value)[:1]
                    if first and first[0] in det_rows_asset:
                        link(cell, det_rows_asset[first[0]])
        if key == "detail":
            sh.sheet_properties.outlinePr.summaryBelow = False
            for i, r in enumerate(rows, start=2):
                if r["_kind"] == "asset":
                    for c in sh[i]:
                        c.fill = asset_fill
                        if c.column_letter != get_column_letter(8):  # conserva el color del riesgo
                            c.font = Font(bold=True, color="FFFFFF")
                elif r["_kind"] == "ep":
                    sh.row_dimensions[i].outline_level = 1
                    for c in sh[i]:
                        if c.column_letter != get_column_letter(8):
                            c.fill = ep_fill
                            c.font = Font(bold=True, color="0F172A")
                else:
                    sh.row_dimensions[i].outline_level = 2 if r["endpoint"] else 1
        sh.freeze_panes = {"by_asset": "B2", "by_vuln": "E2"}.get(key, "A2")
        band_col = {"by_asset": "activo", "by_vuln": "vuln_id"}.get(key)
        if band_col and rows:  # bandas alternas por activo / vulnerabilidad para leer los grupos
            band = PatternFill("solid", fgColor="E2E8F0")
            risk_idx = {i for i, (k, _) in enumerate(cols) if k in RISK_KEYS}
            prev, on = None, False
            for i, r in enumerate(rows, start=2):
                if r.get(band_col) != prev:
                    prev, on = r.get(band_col), not on
                if on:
                    for j, c in enumerate(sh[i]):
                        if j not in risk_idx or not risk_key(c.value):
                            c.fill = band
        if rows:
            sh.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{len(rows) + 1}"
    wb.save(path)


# ===========================================================================
# HTML
# ---------------------------------------------------------------------------
# Informe HTML autocontenido (un único fichero, sin dependencias externas).
#
# La página se compone de una plantilla (``static/report.html``), una hoja de estilos
# (``static/report.css``) y la aplicación JavaScript (``static/report.js``) que dibuja las vistas a
# partir de los datos del escaneo, incrustados como JSON.
# ===========================================================================


def h(value) -> str:
    """Escapa un valor para insertarlo en HTML."""
    return html.escape("" if value is None else str(value))


def _clean(rows: list[dict]) -> list[dict]:
    """Quita los campos internos (prefijo '_') y convierte los conjuntos en listas para JSON."""
    return [{k: (sorted(v) if isinstance(v, set) else v) for k, v in r.items() if not k.startswith("_")} for r in rows]


def _nav(data: dict) -> str:
    fixed = [
        ("s-resumen", "Resumen", None),
        ("s-byasset", "Por activo", ""),
        ("s-byvuln", "Por vulnerabilidad", ""),
        ("s-detail", "Ficha de activo / endpoint", None),
    ]
    buttons = [
        f"<button data-t='{sid}' {'class=on ' if sid == 's-resumen' else ''}onclick=\"tab('{sid}')\">"
        f"{h(label)}{'' if cnt is None else ' <small></small>'}</button>"
        for sid, label, cnt in fixed
    ]
    buttons += [
        f"<button data-t='s-{k}' onclick=\"tab('s-{k}')\">{h(TITLES[k])} "
        f"<small>({len(data.get(k, []))})</small></button>"
        for k in HTML_TABS
    ]
    return "".join(buttons)


def write_html(path: Path, data: dict, summary: list[tuple], eps_json: dict, stamp_h: str) -> None:
    """Genera el informe HTML en ``path``."""
    payload = {
        "meta": {
            "stamp": stamp_h.replace(" ", "_").replace(":", "-"),
            "summary": summary,
            "levels": [PQC_LEVELS[i] for i in range(5)],
            "tabs": HTML_TABS,
        },
        "cols": COLS,
        "titles": TITLES,
        "tables": {k: _clean(data.get(k, [])) for k in HTML_TABS + HTML_DATA_EXTRA},
        "eps": eps_json,
    }
    blob = json.dumps(payload, ensure_ascii=False, default=str).replace("</", "<\\/")
    page = _REPORT_HTML
    for token, value in (
        ("{{CSS}}", _REPORT_CSS),
        ("{{JS}}", _REPORT_JS),
        ("{{NAV}}", _nav(data)),
        ("{{SECTIONS}}", "\n".join(f"<section id='s-{k}'></section>" for k in HTML_TABS)),
        ("{{STAMP}}", h(stamp_h)),
        ("{{DATA}}", blob),
    ):  # DATA al final: su contenido no se vuelve a procesar
        page = page.replace(token, value)
    path.write_text(page, encoding="utf-8")


# ===========================================================================
# PIPELINE
# ---------------------------------------------------------------------------
# Orquestación del escaneo por fases.
#
# 1. Descubrimiento   nmap -sV + NSE sobre cada activo (en paralelo).
# 2. Análisis TLS      testssl.sh, sslscan y sonda ML-KEM sobre cada endpoint TLS/STARTTLS.
# 3. CT                crt.sh para los activos con nombre DNS.
# 4. Análisis          inventario criptográfico, hallazgos y nivel PQC por endpoint.
# 5. CVE               correlación con NVD, CISA KEV y FIRST EPSS.
# 6. Informes          XLSX y HTML nombrados con la fecha/hora de lanzamiento.
#
# Si el usuario interrumpe con Ctrl+C, se genera el informe con lo recopilado hasta entonces.
# ===========================================================================


@dataclass
class ScanContext:
    """Estado compartido por todas las fases de un escaneo."""

    args: argparse.Namespace
    started: dt.datetime = field(default_factory=dt.datetime.now)
    tools: dict = field(default_factory=dict)
    cache: Cache | None = None
    http: HTTP | None = None
    interrupted: bool = False
    parallel: dict = field(default_factory=dict)

    @property
    def stamp(self) -> str:
        """Fecha/hora de lanzamiento: da nombre a los informes."""
        return self.started.strftime("%Y-%m-%d_%H-%M-%S")

    @property
    def rawdir(self) -> Path:
        """Carpeta con las evidencias en bruto (XML de nmap, JSON de testssl, XML de sslscan)."""
        return self.args.output_dir / f"raw_{self.stamp}"


# --------------------------------------------------------------------------- #
# Fases
# --------------------------------------------------------------------------- #


def discover(ctx: ScanContext, assets: list[dict]) -> list[dict]:
    """Fase 1: nmap sobre cada activo. El mismo host:puerto procedente de varios activos se
    fusiona en un único endpoint asociado a todos ellos."""
    PROGRESS.start_phase(0, len(assets))
    results: list[list[dict]] = [[] for _ in assets]
    with cf.ThreadPoolExecutor(max_workers=max(1, ctx.args.workers)) as ex:
        futures = {ex.submit(run_nmap, a, ctx.args, ctx.tools, ctx.rawdir): i for i, a in enumerate(assets)}
        for fut in cf.as_completed(futures):  # el progreso avanza según terminan los activos
            i = futures[fut]
            results[i] = fut.result()
            PROGRESS.advance(f"nmap {assets[i]['raw']}")
    merged: dict[str, dict] = {}
    for found in results:  # se fusiona en el orden del fichero de activos
        for ep in found:
            if ep["key"] in merged:
                m = merged[ep["key"]]
                m["assets"] += [x for x in ep["assets"] if x not in m["assets"]]
                m["raw_files"] += [x for x in ep["raw_files"] if x not in m["raw_files"]]
            else:
                merged[ep["key"]] = ep
    endpoints = list(merged.values())
    for ep in endpoints:
        ep["asset"] = LIST_SEP.join(ep["assets"])
    note(
        "INFO",
        "nmap",
        f"{len(endpoints)} servicios · {sum(e['tls'] for e in endpoints)} TLS/STARTTLS · "
        f"{sum(e['ssh'] for e in endpoints)} SSH",
    )
    return endpoints


def analyze_tls(ctx: ScanContext, endpoints: list[dict]) -> None:
    """Fase 2: testssl.sh, sslscan y sonda ML-KEM sobre los endpoints TLS (en paralelo)."""
    tools, args = ctx.tools, ctx.args
    # Se intercalan las IP (round-robin) para que el límite por IP no deje hilos bloqueados en cola
    by_ip: dict[str, list[dict]] = {}
    for e in endpoints:
        if e["tls"]:
            by_ip.setdefault(e["ip"], []).append(e)
    queues = list(by_ip.values())
    tls_eps = [q[i] for i in range(max((len(q) for q in queues), default=0)) for q in queues if i < len(q)]
    per_host = max(1, args.max_per_host)
    host_slots = {ip: threading.BoundedSemaphore(per_host) for ip in by_ip}
    n_tests = sum(bool(tools[t]) for t in ("testssl", "sslscan", "openssl_pq"))
    PROGRESS.start_phase(1, len(tls_eps) * n_tests)

    def job(ep):
        with host_slots[ep["ip"]]:  # límite de análisis simultáneos contra la misma IP
            return _tls_tests(ep)

    def _tls_tests(ep):
        res = {}
        if tools["testssl"]:
            res["testssl"] = run_testssl(ep, args, tools, ctx.rawdir)
            PROGRESS.advance(f"testssl {ep['key']}")
        if tools["sslscan"]:
            res["sslscan"] = run_sslscan(ep, args, tools, ctx.rawdir)
            PROGRESS.advance(f"sslscan {ep['key']}")
        if tools["openssl_pq"]:
            res["pq"] = pq_probe(ep, args, tools)
            PROGRESS.advance(f"sonda ML-KEM {ep['key']}")
        return ep, res

    with cf.ThreadPoolExecutor(max_workers=max(1, args.tls_workers)) as ex:
        for ep, res in ex.map(job, tls_eps):
            if res.get("testssl", {}).get("ok"):
                parse_testssl(ep, res["testssl"]["items"])
                ep["raw_files"].append(res["testssl"]["path"])
            if res.get("sslscan", {}).get("ok"):
                parse_sslscan(ep, res["sslscan"]["root"])
                ep["raw_files"].append(res["sslscan"]["path"])
            ep["pq_probe"] = res.get("pq", {})


def lookup_ct(ctx: ScanContext, assets: list[dict], endpoints: list[dict]) -> list[dict]:
    """Fase 3: Certificate Transparency (crt.sh) para cada nombre DNS de la lista de activos."""
    rows_all: list[dict] = []
    names = sorted({a["host"].lower() for a in assets if a["kind"] == "dns"})
    if ctx.args.skip_crtsh or ctx.args.offline:
        names = []
    PROGRESS.start_phase(2, len(names))
    for name in names:
        rows = crtsh_lookup(ctx.http, ctx.cache, name, ctx.args)
        PROGRESS.advance(f"crt.sh {name}")
        note("INFO", "crt.sh", f"{name}: {len(rows)} certificados en CT")
        same = [e for e in endpoints if e["target"].lower() == name]
        served = {(merged_cert(e) or {}).get("serial", "").upper().lstrip("0") for e in same}
        tls_same = [e for e in same if e["tls"]] or same
        owners = sorted({a["raw"] for a in assets if a["host"].lower() == name})
        for r in rows:
            r["endpoint"] = LIST_SEP.join(e["key"] for e in tls_same)
            r["activo"] = LIST_SEP.join(owners)
            r["visto_en_servidor"] = "Sí" if r["serial"] and r["serial"].lstrip("0") in served else ""
            if r.get("key_type"):
                r["riesgo"] = classify_pubkey(r["key_type"], r.get("key_bits"))["riesgo"]
        rows_all += rows
    ctx.cache.save()
    return rows_all


def lookup_cves(ctx: ScanContext, endpoints: list[dict]) -> list[dict]:
    """Fase 5: CVE explícitos y por versión de producto, enriquecidos con NVD, KEV y EPSS."""
    args = ctx.args
    intel = None if (args.skip_cve or args.offline) else CVEIntel(ctx.http, ctx.cache, args.nvd_api_key, args)
    if intel is None:
        note("INFO", "CVE", "Enriquecimiento de CVE desactivado")
    try:
        return correlate_cves(endpoints, intel, args)
    except KeyboardInterrupt:
        note("WARN", "CVE", "Interrumpido durante la correlación de CVE")
        return []
    finally:
        ctx.cache.save()


# --------------------------------------------------------------------------- #
# Datos del informe
# --------------------------------------------------------------------------- #


def services_table(endpoints: list[dict]) -> list[dict]:
    """Una fila por servicio abierto descubierto por nmap."""
    return [
        {
            "activo": e["asset"],
            "endpoint": e["key"],
            "ip": e["ip"],
            "hostname": e["hostname"],
            "puerto": e["port"],
            "proto": e["proto"],
            "servicio": e["service"],
            "producto": e["product"],
            "version": e["version"],
            "extra": e["extrainfo"],
            "cpes": ", ".join(e["cpes"]),
            "tipo": ("TLS" + (f"/STARTTLS-{e['starttls']}" if e["starttls"] else ""))
            if e["tls"]
            else ("SSH" if e["ssh"] else ""),
            "nse": ", ".join(sorted(e["scripts"])),
        }
        for e in endpoints
    ]


def build_summary(ctx: ScanContext, assets, endpoints, data) -> tuple[list[tuple], list[tuple]]:
    """Filas de la hoja/pestaña Resumen e indicadores mostrados en consola."""
    args, cves = ctx.args, data["cves"]
    levels: dict[int, int] = {}
    for r in data["posture"]:
        levels[int(r["nivel_pqc"][0])] = levels.get(int(r["nivel_pqc"][0]), 0) + 1
    risk_count: dict[str, int] = {}
    for r in data["findings"] + data["inventory"]:
        risk_count[r["riesgo"]] = risk_count.get(r["riesgo"], 0) + 1
    vulns = data["vulns"]
    kpis = [
        ("Activos", len(assets)),
        ("Servicios abiertos", len(endpoints)),
        ("Endpoints TLS", sum(e["tls"] for e in endpoints)),
        ("Endpoints SSH", sum(e["ssh"] for e in endpoints)),
        ("Con KEX híbrido PQ", sum(r["pq_hibrido"] == "Sí" for r in data["posture"])),
        ("TLS sin TLS 1.3", sum(r["tls13"] == "No" for r in data["posture"])),
        ("Hallazgos críticos/altos", sum(r["riesgo"] in ("CRÍTICO", "ALTO") for r in data["findings"])),
        ("Vulnerabilidades distintas", len(vulns)),
        ("CVE únicos", len({r["cve"] for r in cves})),
        ("CVE en CISA KEV", len({r["cve"] for r in cves if r["kev"] == "Sí"})),
        ("CVE con EPSS ≥ 10 %", len({r["cve"] for r in cves if (r["epss"] or 0) >= 0.1})),
        ("Certificados cuántico-vulnerables", sum(r["vuln_cuantica"] == "Sí" for r in data["certs"])),
    ]
    finished = dt.datetime.now()
    summary = [
        ("Fecha de lanzamiento", ctx.started.strftime("%Y-%m-%d %H:%M:%S")),
        ("Duración", str(finished - ctx.started).split(".")[0]),
        ("Estado", "Interrumpido (resultados parciales)" if ctx.interrupted else "Completado"),
        ("Fichero de activos", str(args.input)),
        ("Activos", len(assets)),
        (
            "Vulnerabilidades distintas",
            f"{len(vulns)} ({sum(v['tipo'] == 'CVE' for v in vulns)} CVE, "
            f"{sum(v['tipo'] != 'CVE' for v in vulns)} de configuración)",
        ),
        ("Herramientas", "; ".join(f"{k}: {v}" for k, v in ctx.tools["versions"].items())),
        (
            "Paralelismo",
            f"{ctx.parallel.get('nmap')} activos con nmap · {ctx.parallel.get('tls')} endpoints TLS · "
            f"máx. {ctx.parallel.get('per_host')} por IP · {ctx.parallel.get('cores')} núcleos",
        ),
        ("Sonda ML-KEM directa (OpenSSL ≥ 3.5)", "Sí" if ctx.tools["openssl_pq"] else "No"),
        (
            "Fuentes de CVE",
            "Desactivadas"
            if (args.skip_cve or args.offline)
            else f"NVD ({'con' if args.nvd_api_key else 'sin'} clave API), CISA KEV, FIRST EPSS",
        ),
        ("Evidencias en bruto", str(ctx.rawdir)),
        *[(f"Elementos de riesgo {k}", risk_count.get(k, 0)) for k in ("CRÍTICO", "ALTO", "MEDIO", "BAJO")],
        *[(f"Endpoints nivel {PQC_LEVELS[i]}", levels.get(i, 0)) for i in range(5)],
        (
            "Plazos de referencia",
            "CNSA 2.0 nuevas adquisiciones NSS: 01/01/2027 · EO 14412 KEX PQC: "
            "31/12/2030 · firmas PQC: 31/12/2031 · NCSC UK: 01/01/2031",
        ),
    ]
    return summary, kpis


# --------------------------------------------------------------------------- #
# Punto de entrada
# --------------------------------------------------------------------------- #


def run_scan(args: argparse.Namespace) -> dict:
    """Ejecuta todas las fases y devuelve las rutas de los informes y los indicadores."""
    ctx = ScanContext(args=args)
    ctx.rawdir.mkdir(parents=True, exist_ok=True)
    try:
        return _run(ctx)
    except BaseException:
        PROGRESS.finish("detenido")
        raise


def _run(ctx: ScanContext) -> dict:
    args = ctx.args

    assets = parse_assets(args.input)
    if not assets:
        raise SystemExit("El fichero de activos no contiene objetivos válidos.")
    note("INFO", "activos", f"{len(assets)} activos cargados de {args.input}")
    ctx.tools = detect_tools(args)
    ctx.parallel = resolve_parallelism(args)
    note(
        "INFO",
        "init",
        f"Paralelismo: {ctx.parallel['nmap']} activos con nmap y {ctx.parallel['tls']} endpoints "
        f"TLS a la vez ({ctx.parallel['cores']} núcleos); máximo {ctx.parallel['per_host']} por IP",
    )
    ctx.cache = Cache(None if args.no_cache else args.cache)
    ctx.http = HTTP(ctx.cache, args.offline)
    PROGRESS.start(enabled=not args.no_progress)

    endpoints: list[dict] = []
    crt_rows: list[dict] = []
    try:
        endpoints = discover(ctx, assets)
        analyze_tls(ctx, endpoints)
        crt_rows = lookup_ct(ctx, assets, endpoints)
    except KeyboardInterrupt:
        ctx.interrupted = True
        note("WARN", "main", "Interrumpido por el usuario: se genera el informe con lo recopilado")

    PROGRESS.start_phase(3, 1)
    data = analyze(endpoints, args)
    PROGRESS.advance("inventario y nivel PQC")
    data["cves"] = [] if ctx.interrupted else lookup_cves(ctx, endpoints)
    data.update({"crtsh": crt_rows, "services": services_table(endpoints), "log": EXEC_LOG})
    enrich_and_group(data)
    eps_json = build_views(endpoints, assets, data)
    build_pairs(data)

    summary, kpis = build_summary(ctx, assets, endpoints, data)
    xlsx = args.output_dir / f"{ctx.stamp}.xlsx"
    html = args.output_dir / f"{ctx.stamp}.html"
    PROGRESS.start_phase(6, 2)
    write_xlsx(xlsx, data, summary)
    PROGRESS.advance(xlsx.name)
    write_html(html, data, summary, eps_json, ctx.started.strftime("%Y-%m-%d %H:%M:%S"))
    PROGRESS.advance(html.name)
    PROGRESS.finish()
    return {"xlsx": xlsx, "html": html, "rawdir": ctx.rawdir, "kpis": kpis, "interrupted": ctx.interrupted}


# ===========================================================================
# CLI
# ---------------------------------------------------------------------------
# Interfaz de línea de comandos: ``Post_Quantum_Crypto_Vulns.py -i activos.txt``.
# ===========================================================================


def build_parser() -> argparse.ArgumentParser:
    """Define las opciones de la línea de comandos, agrupadas por fase."""
    p = argparse.ArgumentParser(
        prog="Post_Quantum_Crypto_Vulns.py",
        description="Inventario criptográfico y de preparación post-cuántica (PQC) con nmap+NSE, testssl.sh, "
        "sslscan y crt.sh, correlado con NVD, CISA KEV y FIRST EPSS. Genera informes XLSX y HTML "
        "nombrados con la fecha y hora de lanzamiento del escaneo.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    g = p.add_argument_group("entrada y salida")
    g.add_argument("-i", "--input", required=True, type=Path, help="fichero .txt con los activos")
    g.add_argument("-o", "--output-dir", default="informes", type=Path, help="carpeta de salida")

    g = p.add_argument_group("nmap")
    g.add_argument("-p", "--ports", default=DEFAULT_PORTS, help="puertos a escanear cuando el activo no indica puerto")
    g.add_argument("--top-ports", type=int, default=0, help="usar --top-ports N en lugar de -p")
    g.add_argument("--nmap-args", default="", help='argumentos adicionales para nmap (p. ej. "-sS")')
    g.add_argument("--host-timeout", type=int, default=1800, help="timeout por activo (s)")
    g.add_argument("--script-timeout", type=int, default=180, help="timeout por script NSE (s)")
    g.add_argument(
        "-w",
        "--workers",
        type=int,
        default=0,
        help="activos escaneados en paralelo (0 = automático: 8 por núcleo, entre 8 y 32)",
    )

    g = p.add_argument_group("análisis TLS")
    g.add_argument("--testssl-path", help="ruta a testssl.sh (se autodetecta si está en el PATH o en /opt/testssl)")
    g.add_argument(
        "--testssl-mode",
        choices=["full", "fast"],
        default="full",
        help="full = ejecución completa; fast = protocolos, cifrados por protocolo, FS, defaults y vulns",
    )
    g.add_argument("--testssl-args", default="", help="argumentos adicionales para testssl.sh")
    g.add_argument("--openssl", help="binario OpenSSL >= 3.5 para la sonda directa ML-KEM")
    g.add_argument("--tool-timeout", type=int, default=900, help="timeout de testssl/sslscan por endpoint (s)")
    g.add_argument(
        "--tls-workers",
        type=int,
        default=0,
        help="endpoints TLS analizados en paralelo (0 = automático: 3 por núcleo, entre 3 y 48)",
    )
    g.add_argument(
        "--max-per-host",
        type=int,
        default=4,
        help="máximo de endpoints TLS de una misma IP analizados a la vez (evita saturar un servidor)",
    )
    g.add_argument("--skip-testssl", action="store_true", help="no ejecutar testssl.sh")
    g.add_argument("--skip-sslscan", action="store_true", help="no ejecutar sslscan")
    g.add_argument("--skip-pqc-probe", action="store_true", help="no ejecutar la sonda ML-KEM")

    g = p.add_argument_group("Certificate Transparency (crt.sh)")
    g.add_argument("--skip-crtsh", action="store_true", help="no consultar crt.sh")
    g.add_argument("--crtsh-subdomains", action="store_true", help="consultar también %%.dominio")
    g.add_argument("--crtsh-exclude-expired", action="store_true", help="excluir certificados caducados")
    g.add_argument(
        "--crtsh-deep",
        type=int,
        default=5,
        help="descargar y analizar los N certificados vigentes más recientes (0 = no)",
    )

    g = p.add_argument_group("inteligencia de vulnerabilidades")
    g.add_argument(
        "--nvd-api-key",
        default=os.environ.get("NVD_API_KEY"),
        help="clave API de NVD (o variable de entorno NVD_API_KEY)",
    )
    g.add_argument("--nvd-max-per-cpe", type=int, default=300, help="máximo de CVE por versión de producto")
    g.add_argument("--skip-cve", action="store_true", help="no consultar NVD, KEV ni EPSS")
    g.add_argument("--skip-cpe-cves", action="store_true", help="no buscar CVE por versión de producto (CPE)")

    g = p.add_argument_group("general")
    g.add_argument("--offline", action="store_true", help="sin consultas a Internet (crt.sh, NVD, KEV, EPSS)")
    g.add_argument(
        "--cache",
        type=Path,
        default=Path.home() / ".cache" / "Post_Quantum_Crypto_Vulns" / "cache.json",
        help="fichero de caché de las consultas a Internet",
    )
    g.add_argument("--no-cache", action="store_true", help="no usar caché")
    g.add_argument("-v", "--verbose", action="store_true", help="mostrar también los comandos ejecutados")
    g.add_argument("--no-progress", action="store_true", help="no mostrar la barra de progreso")
    g.add_argument(
        "--status-file",
        type=Path,
        help="escribir el progreso y el resultado en este fichero JSON (lo usa la interfaz web)",
    )
    return p


def main(argv: list[str] | None = None) -> None:
    """Punto de entrada del script."""
    args = build_parser().parse_args(argv)
    # Si se lanzó desde un proceso que ignora SIGINT (servicio, segundo plano), se restaura el
    # comportamiento normal para que Ctrl+C o la interfaz web puedan detener el escaneo con informe parcial.
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, signal.default_int_handler)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )
    if not args.input.is_file():
        sys.exit(f"No existe el fichero de activos: {args.input}")

    if args.status_file:
        PROGRESS.set_status_file(args.status_file)

    print(f"\n  Post_Quantum_Crypto_Vulns {__version__}\n  Escanee sólo activos para los que tenga autorización.\n")
    try:
        out = run_scan(args)
    except BaseException as e:
        PROGRESS.write_status(
            "stopped" if isinstance(e, KeyboardInterrupt) else "error", error=f"{type(e).__name__}: {e}"
        )
        raise
    PROGRESS.write_status(
        "completed",
        percent=100.0,
        interrupted=out["interrupted"],
        kpis=out["kpis"],
        outputs={"xlsx": out["xlsx"].name, "html": out["html"].name, "rawdir": out["rawdir"].name},
    )
    print(f"\n  Informes generados:\n    {out['xlsx']}\n    {out['html']}\n  Evidencias: {out['rawdir']}\n")
    for k, v in out["kpis"]:
        print(f"    {k:<36} {v}")


if __name__ == "__main__":
    main()
