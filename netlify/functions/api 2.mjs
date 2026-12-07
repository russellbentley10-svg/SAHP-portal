import {getStore} from "@netlify/blobs";
import crypto from "node:crypto";
const E=process.env;
const RANKS=["Probationary Trooper","Trooper","Master Trooper","Corporal","Sergeant","Staff Sergeant","Master Sergeant","Lieutenant","Captain","Commander","Assistant Chief","Chief","Assistant Commissioner","Deputy Commissioner","Commissioner"];
const HIGH=RANKS.indexOf("Assistant Chief"),SUP=RANKS.indexOf("Sergeant"),CAPT=RANKS.indexOf("Captain");
const SLOTS={"Probationary Trooper":1e9,"Trooper":1e9,"Corporal":35,"Master Trooper":35,"Sergeant":6,"Staff Sergeant":6,"Master Sergeant":6,"Lieutenant":6,"Captain":3,"Commander":3,"Assistant Chief":2,"Chief":1,"Assistant Commissioner":2,"Deputy Commissioner":1,"Commissioner":1};
const TYPES=["bodycam","incident","force","fto","cert","loa","bolo","warrant","sub","wanted","stolen","equip"],STATUS=["Pending","Approved","Rejected","Correction Requested"];
const PERMS=["troopers","ia","discipline","certs","announcements","settings","reports"];
const OWN=(E.OWNER_DISCORD_IDS||"").split(",").map(x=>x.trim()).filter(Boolean);
const BASE=(E.BASE_URL||E.URL||"").replace(/\/$/,"");
const sig=p=>crypto.createHmac("sha256",E.SESSION_SECRET||"").update(p).digest("base64url");
const sign=o=>{const p=Buffer.from(JSON.stringify(o)).toString("base64url");return p+"."+sig(p)};
const verify=t=>{try{const [p,s]=t.split(".");if(s!==sig(p))return null;const o=JSON.parse(Buffer.from(p,"base64url"));return o.exp>Date.now()?o:null}catch{return null}};
const cookies=r=>Object.fromEntries((r.headers.get("cookie")||"").split(";").map(c=>c.trim()).filter(Boolean).map(c=>{const i=c.indexOf("=");return[c.slice(0,i),c.slice(i+1)]}));
const ck=(n,v,age)=>`${n}=${v}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;
const J=(o,s=200,h={})=>new Response(JSON.stringify(o),{status:s,headers:{"Content-Type":"application/json",...h}});
const bad=(s,m)=>J({error:m||"Not allowed"},s);
const cl=(v,n=80)=>String(v??"").trim().slice(0,n);
const prof=(D,id)=>D.profiles.find(p=>p.id===id);
const role=(D,u)=>{const p=prof(D,u.id),ok=!!p&&!!p.approved,ri=p?RANKS.indexOf(p.rank):-1,commissioner=ok&&(p.rank==="Commissioner"||OWN.includes(u.id)),perms=ok&&p.admin?(p.perms||[]):[];
 return {p,member:!!p,ok,ri,commissioner,admin:ok&&!!p.admin,perms,high:ok&&ri>=HIGH,sup:ok&&ri>=SUP,ia:ok&&p.ia==="approved",can:k=>commissioner||perms.includes(k)}};
const iaAcc=R=>R.ia||R.commissioner;
const canRev=(R,q)=>R.can("reports")||R.high||(q.type==="bodycam"&&R.ok&&R.ri>=CAPT);
const rolePub=R=>({commissioner:R.commissioner,admin:R.admin,perms:R.perms,ia:R.ia,sup:R.sup,high:R.high,ok:R.ok});
const pv=(p,R)=>{const o={id:p.id,discord:p.discord,name:p.name,rank:p.rank,badge:p.badge,call:p.call,swat:p.swat,pos:p.pos,approved:p.approved,division:p.division||""};
 if(R.can("troopers")){o.reqRank=p.reqRank||"";o.admin=!!p.admin;o.perms=p.perms||[];o.ia=p.ia||"none"}
 if(R.can("ia")){o.ia=p.ia||"none";o.iaq=p.iaq;o.iaRank=p.iaRank;o.iaCall=p.iaCall;o.iaAuth=p.iaAuth}
 return o};
const PRI=["Low","Medium","High","Critical"];
const mine=(r,u)=>r.by===u.id||r.userId===u.id;
const mgr=R=>R.high||R.can("troopers"),certM=R=>R.high||R.can("certs");
const COLS={
 calls:{f:["title","priority","location","desc","status","units","caller"],req:["title","location"],num:"C",hist:["status","priority","units"],en:{priority:PRI,status:["Pending","Dispatched","On scene","Closed"]},read:R=>R.member,create:R=>R.member,edit:(R,r,u)=>R.sup||r.by===u.id,del:R=>R.sup},
 sched:{f:["date","start","end","division","supervisor","roster","notes"],req:["date","start","end","supervisor"],read:R=>R.member,create:R=>R.sup,edit:R=>R.sup,del:R=>R.sup},
 attend:{f:["shiftId","userId","status","note"],req:["shiftId","userId","status"],nf:"person",en:{status:["Present","Late","Absent","Excused"]},read:(R,r,u)=>R.sup||r.userId===u.id,create:R=>R.sup,edit:R=>R.sup,del:R=>R.sup},
 shrep:{f:["shiftId","summary","calls","incidents"],req:["shiftId","summary"],read:R=>R.sup,create:R=>R.sup,edit:(R,r,u)=>R.high||r.by===u.id,del:R=>R.high},
 courses:{f:["title","kind","desc","content","passScore","questions"],req:["title","kind"],en:{kind:["Course","Written exam","Practical"]},read:R=>R.member,create:certM,edit:certM,del:certM,view:(R,r)=>certM(R)?r:{...r,questions:(r.questions||[]).map(q=>({q:q.q,o:q.o}))}},
 evals:{f:["userId","course","result","score","notes"],req:["userId","course","result"],nf:"trainee",en:{result:["Pass","Fail"]},read:(R,r,u)=>r.userId===u.id||R.sup,create:R=>R.sup,edit:R=>R.high,del:R=>R.high,after:(D,r)=>{if(r.result==="Pass")trainRec(D,{userId:r.userId,name:r.trainee,courseId:"eval:"+r.id,title:r.course,kind:"Practical",score:r.score||"",passed:true})}},
 trainrec:{f:[],read:(R,r,u)=>r.userId===u.id||R.sup||R.can("certs"),create:()=>false,edit:()=>false,del:R=>R.commissioner},
 certs:{f:["userId","cert","note"],req:["userId","cert"],nf:"name",read:(R,r,u)=>r.userId===u.id||R.sup||R.can("certs"),create:R=>R.can("certs"),edit:R=>R.can("certs"),del:R=>R.can("certs")},
 promos:{f:["userId","fromRank","toRank","status","notes"],req:["userId","toRank"],nf:"name",en:{status:["Eligible","Under review","Promoted","Denied"],fromRank:["",...RANKS],toRank:RANKS},read:(R,r,u)=>r.userId===u.id||mgr(R),create:mgr,edit:mgr,del:mgr},
 commends:{f:["userId","kind","title","reason"],req:["userId","title"],nf:"name",en:{kind:["Commendation","Award","Medal","Letter of recognition"]},read:R=>R.member,create:R=>R.sup,edit:R=>R.high,del:R=>R.high},
 disc:{f:["userId","kind","reason","status","expires"],req:["userId","kind","reason"],nf:"name",en:{kind:["Verbal warning","Written warning","Suspension","Demotion","Termination"],status:["Active","Expired","Rescinded"]},read:(R,r,u)=>r.userId===u.id||R.can("discipline")||R.ia,create:R=>R.can("discipline"),edit:R=>R.can("discipline"),del:R=>R.can("discipline")},
 vehassign:{f:["userId","vehicle","unit","plate","status"],req:["userId","vehicle"],nf:"name",en:{status:["Assigned","Returned","Out of service"]},read:(R,r,u)=>r.userId===u.id||R.sup,create:R=>R.sup,edit:R=>R.sup,del:R=>R.sup},
 court:{f:["caseNo","defendant","charges","court","outcome","date"],req:["caseNo","defendant"],read:R=>R.member,create:R=>R.member,edit:(R,r,u)=>r.by===u.id||R.high,del:R=>R.high},
 patrol:{f:["date","area","summary","stops","citations","arrests","hours"],req:["date","summary"],read:(R,r,u)=>r.by===u.id||R.sup,create:R=>R.member,edit:(R,r,u)=>r.by===u.id||R.high,del:(R,r,u)=>r.by===u.id||R.high},
 ia_cases:{gate:iaAcc,f:["title","priority","status","subject","assigned","summary","opened","closed"],req:["title"],num:"IA",hist:["status","priority","assigned"],en:{priority:["Low","Medium","High","Urgent"],status:["Pending","Active","Closed"]},read:iaAcc,create:iaAcc,edit:iaAcc,del:R=>R.commissioner},
 ia_complaints:{gate:iaAcc,f:["against","date","loc","desc","evidence","status"],req:["against","desc"],num:"CMP",en:{status:["New","Reviewing","Linked to case","Dismissed"]},lock:(f,R)=>f==="status"&&!iaAcc(R),init:r=>{r.status="New"},read:iaAcc,create:R=>R.member,edit:iaAcc,del:iaAcc},
 ia_evidence:{gate:iaAcc,f:["caseNum","type","desc","link"],req:["caseNum","desc"],en:{type:["Bodycam","Photo","Document","Witness statement","Other"]},read:iaAcc,create:iaAcc,edit:iaAcc,del:iaAcc},
 ia_reports:{gate:iaAcc,f:["caseNum","title","body"],req:["caseNum","title","body"],read:iaAcc,create:iaAcc,edit:iaAcc,del:R=>R.commissioner}
};
const trainRec=(D,o)=>{(D.rec.trainrec=D.rec.trainrec||[]).unshift({id:"r"+Date.now()+Math.floor(Math.random()*999),by:o.userId,at:new Date().toISOString(),...o})};
export default async (req)=>{
 if(!E.CLIENT_ID||!E.CLIENT_SECRET||!E.SESSION_SECRET)return bad(500,"Server is not configured (missing CLIENT_ID, CLIENT_SECRET or SESSION_SECRET).");
 const url=new URL(req.url),P=url.pathname,M=req.method,C=cookies(req),u=C.sahp?verify(C.sahp):null;
 if(P==="/auth/discord"){const st=crypto.randomBytes(16).toString("hex"),d=new URL("https://discord.com/oauth2/authorize");d.search=new URLSearchParams({client_id:E.CLIENT_ID,redirect_uri:BASE+"/auth/callback",response_type:"code",scope:E.GUILD_ID?"identify guilds":"identify",state:st}).toString();return new Response(null,{status:302,headers:{Location:d.toString(),"Set-Cookie":ck("st",st,600)}})}
 if(P==="/auth/callback"){try{const code=url.searchParams.get("code");if(!code||url.searchParams.get("state")!==C.st)throw new Error("state");
  const tk=await(await fetch("https://discord.com/api/oauth2/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({client_id:E.CLIENT_ID,client_secret:E.CLIENT_SECRET,grant_type:"authorization_code",code,redirect_uri:BASE+"/auth/callback"})})).json();if(!tk.access_token)throw new Error("token");
  const h={Authorization:"Bearer "+tk.access_token},du=await(await fetch("https://discord.com/api/users/@me",{headers:h})).json();if(!du.id)throw new Error("user");
  if(E.GUILD_ID){const g=await(await fetch("https://discord.com/api/users/@me/guilds",{headers:h})).json();if(!Array.isArray(g)||!g.some(x=>x.id===E.GUILD_ID))return new Response("You must be a member of the department Discord server to log in.",{status:403})}
  const hd=new Headers({Location:"/"});hd.append("Set-Cookie",ck("sahp",sign({id:du.id,username:du.username,exp:Date.now()+30*864e5}),30*86400));hd.append("Set-Cookie",ck("st","",0));return new Response(null,{status:302,headers:hd})}catch(e){return new Response("Discord login failed. Go back and try again.",{status:400})}}
 if(P==="/auth/logout")return new Response(null,{status:302,headers:{Location:"/","Set-Cookie":ck("sahp","",0)}});
 const store=getStore({name:"sahp",consistency:"strong"});
 const D={reqs:[],shifts:[],profiles:[],ann:[],cfg:null,rec:{},seq:{},settings:{},...(await store.get("data",{type:"json"})||{})};
 D.rec=D.rec||{};D.seq=D.seq||{};D.settings=D.settings||{};
 const save=()=>store.setJSON("data",D),now=()=>new Date().toISOString();
 if(P==="/api/me"){if(!u)return J({auth:null});const R=role(D,u);return J({auth:{id:u.id,username:u.username},profile:R.p||null,role:rolePub(R),settings:D.settings})}
 if(!u)return bad(401,"Sign in with Discord first.");
 const R=role(D,u),me=R.p,body=async()=>await req.json().catch(()=>({}));
 if(P==="/api/cfg"){if(M==="GET")return J(D.cfg);if(M==="PUT"){if(!(R.high||R.can("settings")))return bad(403);D.cfg=await body();await save();return J({ok:1})}}
 if(P==="/api/settings"&&M==="PUT"){if(!R.can("settings"))return bad(403,"Only the Commissioner or an authorized administrator can change settings.");const b=await body();D.settings={deptName:cl(b.deptName,60),banner:cl(b.banner,500),lockSignups:!!b.lockSignups};await save();return J({ok:1,settings:D.settings})}
 if(P==="/api/ia/directory"&&M==="GET"){if(!iaAcc(R))return bad(403,"Internal Affairs personnel only.");return J(D.profiles.filter(p=>p.ia==="approved").map(p=>({id:p.id,name:p.name,rank:p.rank,call:p.call,discord:p.discord,iaRank:p.iaRank,iaCall:p.iaCall})))}
 if(P==="/api/board"&&M==="GET"){if(!R.member)return bad(403,"Complete your profile first.");const td=now().slice(0,10);return J(D.reqs.filter(x=>["bolo","warrant","wanted","stolen"].includes(x.type)&&x.status==="Approved"&&(!x.f||!x.f.expires||x.f.expires>=td)).map(x=>({id:x.id,type:x.type,f:x.f,name:x.name,at:x.at})))}
 if(P==="/api/team"&&M==="GET"){if(!R.sup)return bad(403,"Supervisors only.");return J(D.profiles.filter(p=>R.commissioner||RANKS.indexOf(p.rank)<R.ri).map(p=>pv(p,R)))}
 let m;
 if(P==="/api/admin"&&M==="POST"){const b=await body(),t=prof(D,b.id),a=b.action;
  if(a==="approveRank"||a==="setRank"||a==="setCall"||a==="setDivision"||a==="removeTrooper"){if(!R.can("troopers"))return bad(403,"You do not have permission to manage troopers.");if(!t)return bad(404,"No such trooper.")}
  if(a==="approveRank"){if(!t.reqRank)return bad(400,"No pending request.");if(b.ok){const rk=t.reqRank;if(rk==="Commissioner"&&!R.commissioner)return bad(403);if(D.profiles.filter(p=>p.rank===rk&&p.id!==t.id).length>=SLOTS[rk])return bad(400,rk+" has no open slots.");t.rank=rk}t.reqRank=""}
  else if(a==="setRank"){if(!RANKS.includes(b.rank))return bad(400,"Bad rank.");if(b.rank==="Commissioner"&&!R.commissioner)return bad(403,"Only the Commissioner can assign Commissioner.");if(D.profiles.filter(p=>p.rank===b.rank&&p.id!==t.id).length>=SLOTS[b.rank])return bad(400,b.rank+" has no open slots.");t.rank=b.rank;t.reqRank="";t.approved=true}
  else if(a==="setCall"){const c=cl(b.call,20);if(!c)return bad(400,"Enter a callsign.");if(D.profiles.some(p=>p.id!==t.id&&p.call.toLowerCase()===c.toLowerCase()))return bad(400,"That callsign is already in use.");t.call=c}
  else if(a==="setDivision"){t.division=cl(b.division,60)}
  else if(a==="removeTrooper"){if(t.id===u.id||OWN.includes(t.id))return bad(400,"You cannot remove this account.");if(t.rank==="Commissioner"&&!R.commissioner)return bad(403);D.profiles=D.profiles.filter(p=>p.id!==t.id)}
  else if(a==="iaDecision"){if(!R.can("ia"))return bad(403,"You do not have permission to manage Internal Affairs membership.");const x=prof(D,b.id);if(!x)return bad(404,"No such trooper.");const s=b.status,cur=x.ia||"none";
   if(s==="approved"){if(!["pending","denied"].includes(cur)&&!(cur==="revoked"&&R.commissioner))return bad(400,"This application cannot be approved from status "+cur+".");}
   else if(s==="denied"){if(cur!=="pending")return bad(400,"Only pending applications can be denied.")}
   else if(s==="revoked"){if(cur!=="approved")return bad(400,"Only approved members can be revoked.")}
   else return bad(400,"Bad status.");x.ia=s;x.iaBy=me.name;x.iaAt=now()}
  else if(a==="setPerms"){if(!R.commissioner)return bad(403,"Only the Commissioner can assign administrator permissions.");const x=prof(D,b.id);if(!x)return bad(404,"No such trooper.");x.admin=!!b.admin;x.perms=x.admin?(Array.isArray(b.perms)?b.perms.filter(k=>PERMS.includes(k)):[]):[]}
  else return bad(400,"Unknown action.");
  await save();return J({ok:1})}
 if((m=P.match(/^\/api\/exam\/([\w-]+)\/(submit|complete)$/))&&M==="POST"){if(!me)return bad(403,"Complete your profile first.");const c=(D.rec.courses||[]).find(x=>x.id===m[1]);if(!c)return bad(404,"No such course.");const b=await body();
  if(m[2]==="submit"){if(c.kind!=="Written exam"||!(c.questions||[]).length)return bad(400,"This is not an exam.");const ans=Array.isArray(b.answers)?b.answers:[];let ok=0;c.questions.forEach((q,i)=>{if(Number(ans[i])===q.a)ok++});const pct=Math.round(ok/c.questions.length*100),pass=pct>=(Number(c.passScore)||70);trainRec(D,{userId:u.id,name:me.name,courseId:c.id,title:c.title,kind:"Written exam",score:pct+"%",passed:pass});await save();return J({score:pct,passed:pass,correct:ok,total:c.questions.length})}
  if(c.kind!=="Course")return bad(400,"Only courses can be marked complete here.");if(!(D.rec.trainrec||[]).some(r=>r.userId===u.id&&r.courseId===c.id&&r.passed))trainRec(D,{userId:u.id,name:me.name,courseId:c.id,title:c.title,kind:"Course",score:"",passed:true});await save();return J({ok:1})}
 if(m=P.match(/^\/api\/rec\/(\w+)(?:\/([\w-]+)(?:\/(note))?)?$/)){const c=m[1],id=m[2],sub=m[3],K=COLS[c];if(!K)return bad(404,"Not found");if(!me)return bad(403,"Complete your profile first.");
  const arr=D.rec[c]=D.rec[c]||[],view=r=>({...(K.view?K.view(R,r):r),_e:!!K.edit(R,r,u),_d:!!K.del(R,r,u)});
  if(M==="GET"&&!id){if(K.gate&&!K.gate(R))return bad(403,"You do not have access to this section.");}
  if(M==="GET"&&!id)return J({rows:arr.filter(r=>K.read(R,r,u)).map(view),create:!!K.create(R,u)});
  if(!id)return bad(405);
  let r=arr.find(x=>x.id===id);
  if(M==="DELETE"){if(!r)return bad(404);if(!K.del(R,r,u))return bad(403);D.rec[c]=arr.filter(x=>x.id!==id);await save();return J({ok:1})}
  if(M==="POST"&&sub==="note"){if(!r)return bad(404);if(!K.read(R,r,u)||!K.edit(R,r,u))return bad(403);const b=await body(),t=cl(b.text,1500);if(!t)return bad(400,"Enter a note.");(r.notes=r.notes||[]).push({at:now(),by:me.name,text:t});await save();return J({ok:1})}
  if(M!=="PUT"||sub)return bad(405);
  const b=await body();let created=false;
  if(!r){if(!K.create(R,u))return bad(403);if(!/^r\d+$/.test(id))return bad(400,"Bad id.");r={id,by:u.id,byName:me.name,at:now()};if(K.num){D.seq[c]=(D.seq[c]||0)+1;r.num=K.num+"-"+new Date().getFullYear()+"-"+String(D.seq[c]).padStart(4,"0")}if(K.init)K.init(r);arr.unshift(r);created=true}
  else if(!K.edit(R,r,u))return bad(403);
  const before={...r};
  for(const f of K.f){if(!(f in b))continue;if(K.lock&&K.lock(f,R))continue;let v=b[f];
   if(f==="questions"){if(!Array.isArray(v))return bad(400,"Questions must be a list.");v=v.slice(0,50).map(q=>({q:cl(q.q,300),o:(Array.isArray(q.o)?q.o:[]).slice(0,6).map(x=>cl(x,200)),a:Number(q.a)}));if(v.some(q=>!q.q||q.o.length<2||!(q.a>=0&&q.a<q.o.length)))return bad(400,"Each question needs text, at least 2 options and a valid correct answer.")}
   else{v=cl(v,f==="desc"||f==="summary"||f==="body"||f==="content"||f==="notes"||f==="reason"?4000:200);if(K.en&&K.en[f]&&v&&!K.en[f].includes(v))return bad(400,"Invalid value for "+f+".")}
   r[f]=v}
  for(const f of K.req||[]){if(!r[f])return bad(400,"Please fill in: "+f)}
  if(K.nf&&r.userId){const p=prof(D,r.userId);if(!p)return bad(400,"Unknown trooper.");r[K.nf]=p.name}
  if(K.hist&&!created){const ch=K.hist.filter(f=>before[f]!==r[f]).map(f=>f+": "+(before[f]||"-")+" to "+(r[f]||"-"));if(ch.length)(r.history=r.history||[]).push({at:now(),by:me.name,txt:ch.join("; ")})}
  if(created&&K.after)K.after(D,r,R);
  await save();return J({ok:1,id,num:r.num})}
 if(!(m=P.match(/^\/api\/data\/(reqs|shifts|profiles|ann)(?:\/([\w-]+))?$/)))return bad(404,"Not found");
 const c=m[1],id=m[2];
 if(M==="GET"){if(c==="profiles")return J(D.profiles.map(p=>pv(p,R)));if(!me)return bad(403,"Complete your profile first.");return J(c==="reqs"?D.reqs.filter(x=>x.by===u.id||canRev(R,x)):D[c])}
 if(M==="DELETE"){if(c==="profiles"||!id)return bad(404);if(c==="ann"?!(R.high||R.can("announcements")):!R.high)return bad(403);D[c]=D[c].filter(x=>x.id!==id);await save();return J({ok:1})}
 if(M!=="PUT"||!id)return bad(405);
 const b=await body();
 if(c==="profiles"){if(id!==u.id)return bad(403,"Use the management tools to change other members.");
  const rank=RANKS.includes(b.rank)?b.rank:null,name=cl(b.name,60),badge=cl(b.badge,20),call=cl(b.call,20);
  if(!rank||!name||!badge||!call)return bad(400,"Fill in name, rank, badge number and callsign.");
  const iaq=b.iaq==="Yes"?"Yes":b.iaq==="No"?"No":null;if(!iaq)return bad(400,"Answer the Internal Affairs membership question.");
  let iaRank="",iaCall="",iaAuth="";if(iaq==="Yes"){iaRank=cl(b.iaRank,60);iaCall=cl(b.iaCall,20);iaAuth=cl(b.iaAuth,300);if(!iaRank||!iaCall||!iaAuth)return bad(400,"IA rank/position, IA callsign and authorization information are required.")}
  if(D.profiles.some(p=>p.id!==u.id&&p.call.toLowerCase()===call.toLowerCase()))return bad(400,"That callsign is already in use.");
  const old=me,owner=OWN.includes(u.id);
  if(!old&&D.settings.lockSignups&&!owner)return bad(403,"New registrations are currently closed.");
  let ia=old?.ia||"none";
  if(iaq==="Yes"){if(ia==="none"||ia==="pending"||ia==="denied")ia="pending";else if(ia==="approved"&&(old.iaRank!==iaRank||old.iaCall!==iaCall||old.iaAuth!==iaAuth))ia="pending"}
  else if(ia==="approved"||ia==="pending")ia="none";
  const p=old||{id:u.id,approved:true,rank:"Trooper",reqRank:""};
  let want=rank;
  if(owner){p.rank=want;p.reqRank=""}
  else if(!old){if(RANKS.indexOf(want)>=SUP){p.rank="Trooper";p.reqRank=want}else{if(D.profiles.filter(x=>x.rank===want).length>=SLOTS[want])return bad(400,want+" has no open slots.");p.rank=want}}
  else if(want!==old.rank){if(RANKS.indexOf(want)<RANKS.indexOf(old.rank)){p.rank=want;p.reqRank=""}else p.reqRank=want}
  else p.reqRank="";
  Object.assign(p,{discord:u.username,name,badge,call,swat:b.swat?"1":"",pos:cl(b.pos,60),iaq,iaRank,iaCall,iaAuth,ia});
  if(!old)D.profiles.push(p)}
 else{if(!me)return bad(403,"Complete your profile first.");
  if(c==="reqs"){const old=D.reqs.find(x=>x.id===id);
   if(!old){if(!/^q\d+$/.test(id)||!TYPES.includes(b.type))return bad(400,"Bad request");D.reqs.unshift({id,type:b.type,name:cl(b.name,60)||me.name,badge:cl(b.badge,20)||me.badge,call:cl(b.call,20)||me.call,rank:RANKS.includes(b.rank)?b.rank:me.rank,f:b.f&&typeof b.f==="object"?b.f:{},by:u.id,discord:u.username,status:"Pending",at:now(),unread:false,hist:[]})}
   else if(canRev(R,old)){if(STATUS.includes(b.status))old.status=b.status;old.unread=!!b.unread;if(Array.isArray(b.hist))old.hist=b.hist.slice(-50);old.reviewer=cl(b.reviewer,60)}
   else if(old.by===u.id)old.unread=false;else return bad(403)}
  else if(c==="shifts"){const old=D.shifts.find(x=>x.id===id);
   if(!old){if(!/^h\d+$/.test(id))return bad(400,"Bad request");if(D.shifts.some(x=>x.by===u.id&&!x.end))return bad(400,"You are already clocked in.");D.shifts.unshift({id,by:u.id,name:me.name,rank:me.rank,call:me.call,badge:me.badge,discord:u.username,start:now(),end:null,status:"Pending"})}
   else{if(old.by===u.id&&!old.end&&b.end)old.end=now();if((R.high||(R.sup&&RANKS.indexOf(old.rank)<R.ri))&&["Pending","Approved","Denied"].includes(b.status))old.status=b.status}}
  else if(c==="ann"){if(!(R.high||R.can("announcements")))return bad(403,"Only Assistant Chief and above can post announcements.");const old=D.ann.find(x=>x.id===id),a={id,d:cl(b.d,10),t:cl(b.t,120),b:cl(b.b,2000)};if(old)Object.assign(old,a);else{D.ann.unshift(a);
    if(E.DISCORD_WEBHOOK_URL)await fetch(E.DISCORD_WEBHOOK_URL,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({content:("**"+a.t+"**\n"+a.b).slice(0,1900)})}).catch(()=>{})}}}
 await save();return J({ok:1})};
export const config={path:["/api/*","/auth/*"]};
