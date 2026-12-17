// tiny DOM stub: enough to run bx-ui end to end under node
const fs=require('fs');const html=fs.readFileSync(process.argv[2],'utf8');
const scripts=[...html.matchAll(/<script id="(bx-[a-z]+)">([\s\S]*?)<\/script>/g)].map(m=>[m[1],m[2]]);
const els={};const radios=[];
function El(id,attrs){this.id=id;this.innerHTML='';this.textContent='';this.className='';this.style={};this.value=attrs.value||'';this.type=attrs.type||'';this.name=attrs.name||'';this.checked=!!attrs.checked;this.L={};}
El.prototype.addEventListener=function(t,f){(this.L[t]=this.L[t]||[]).push(f)};
El.prototype.fire=function(t){(this.L[t]||[]).forEach(f=>f({}))};
for(const m of html.matchAll(/<(input|div|span|ol|code|button)\b([^>]*)>/g)){const a={};for(const k of m[2].matchAll(/([a-z-]+)(?:="([^"]*)")?/g))a[k[1]]=k[2]===undefined?true:k[2];if(a.id){const e=new El(a.id,a);els[a.id]=e;if(a.type==='radio')radios.push(e);}}
global.document={getElementById:i=>els[i]||null,
 querySelector:s=>{const m=s.match(/name="(\w+)"\]:checked/);return radios.find(r=>r.name===m[1]&&r.checked)||null},
 querySelectorAll:s=>{const m=s.match(/name="(\w+)"/);return m?radios.filter(r=>r.name===m[1]):[]}};
global.window=global;global.navigator={};
const timers=[];global.setTimeout=(f)=>{timers.push(f);return timers.length};global.clearTimeout=()=>{};
const src=scripts.map(s=>s[0]==='bx-core'?s[1].replace(/^var BX =/m,'globalThis.BX ='):s[0]==='bx-model'?s[1].replace(/^var BXM =/m,'globalThis.BXM ='):s[0]==='bx-expect'?s[1].replace('var EXPECT','globalThis.EXPECT'):s[1]).join('\n;\n');
eval(src);
while(timers.length)timers.shift()();
const pick=(n,v)=>{radios.filter(r=>r.name===n).forEach(r=>r.checked=r.value===v);radios.find(r=>r.name===n&&r.value===v).fire('change');while(timers.length)timers.shift()();};
const strip=s=>s.replace(/<[^>]+>/g,' ').replace(/\s+/g,' ').trim();
console.log('CHECK',JSON.stringify(window.__bxCheck),'|',strip(els['st-text'].innerHTML));
for(const sc of ['normal','thief','tower','early'])for(const sp of ['0','36','72','144']){pick('sp',sp);pick('sc',sc);
 console.log(sc,sp,'|',els.out.textContent.slice(0,60),'| now:',strip(els.now.innerHTML).slice(0,80),'| ev',(els.ev.innerHTML.match(/<li/g)||[]).length,'| tl',els.tl.innerHTML.length);}
pick('sc','tower');pick('sp','36');els.h.value='10';els.h.fire('input');console.log('h10',strip(els.now.innerHTML));
console.log('bars',strip(els.bars.innerHTML));
console.log('tx',strip(els.txlist.innerHTML).slice(0,900));
console.log('sum',els['amt-sum'].textContent);
pick('sp','144');console.log('tx144',strip(els.txlist.innerHTML).slice(-200));
pick('sp','0');console.log('R1 seq0', /R1 갱신[^]*?0xffffffff/.test(strip(els.txlist.innerHTML)));
els.btc.value='0.5';els.btc.fire('input');while(timers.length)timers.shift()();console.log('sum05',els['amt-sum'].textContent);
console.log('bx',els['bx-text'].textContent===EXPECT.bx1_v2_text,els['bx-verdict'].textContent);
els['bx-amt'].fire('click');console.log('amt',els['bx-verdict'].className);
els['bx-reset'].fire('click');els['bx-sig'].fire('click');console.log('sig',els['bx-verdict'].className);
els['bx-reset'].fire('click');console.log('reset',els['bx-verdict'].className);
