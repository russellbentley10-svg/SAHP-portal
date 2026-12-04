import {getStore} from "@netlify/blobs";
import crypto from "node:crypto";
const E=process.env;
const RANKS=["Probationary Trooper","Trooper","Master Trooper","Corporal","Sergeant","Staff Sergeant","Master Sergeant","Lieutenant","Captain","Commander","Assistant Chief","Chief","Assistant Commissioner","Deputy Commissioner","Commissioner"];
const HIGH=RANKS.indexOf("Assistant Chief");
const SLOTS={"Probationary Trooper":1e9,"Trooper":1e9,"Corporal":35,"Master Trooper":35,"Sergeant":6,"Staff Sergeant":6,"Master Sergeant":6,"Lieutenant":6,"Captain":3,"Commander":3,"Assistant Chief":2,"Chief":1,"Assistant Commissioner":2,"Deputy Commissioner":1,"Commissioner":1};
const TYPES=["bodycam","incident","force","fto","cert","loa","bolo","warrant","sub"],STATUS=["Pending","Approved","Rejected","Correction Requested"];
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
const rankOk=(D,u,min)=>{const p=prof(D,u.id);return !!p&&p.approved&&RANKS.indexOf(p.rank)>=RANKS.indexOf(min)};
const high=(D,u)=>rankOk(D,u,"Assistant Chief"),canRev=(D,u,q)=>rankOk(D,u,q.type==="bodycam"?"Captain":"Assistant Chief");
export default async (req)=>{
 if(!E.CLIENT_ID||!E.CLIENT_SECRET||!E.SESSION_SECRET)return bad(500,"Server is not configured (missing CLIENT_ID, CLIENT_SECRET or SESSION_SECRET).");
 const url=new URL(req.url),P=url.pathname,M=req.method,C=cookies(req),u=C.sahp?verify(C.sahp):null;
 if(P==="/auth/discord"){const st=crypto.randomBytes(16).toString("hex"),d=new URL("https://discord.com/oauth2/authorize");d.search=new URLSearchParams({client_id:E.CLIENT_ID,redirect_uri:BASE+"/auth/callback",response_type:"code",scope:E.GUILD_ID?"identify guilds":"identify",state:st}).toString();return new Response(null,{status:302,headers:{Location:d.toString(),"Set-Cookie":ck("st",st,600)}})}
 if(P==="/auth/callback"){try{const code=url.searchParams.get("code");if(!code||url.searchParams.get("state")!==C.st)throw new Error("state");
  const tk=await(await fetch("https://discord.com/api/oauth2/token",{method:"POST",headers:{"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({client_id:E.CLIENT_ID,client_secret:E.CLIENT_SECRET,grant_type:"authorization_code",code,redirect_uri:BASE+"/auth/callback"})})).json();if(!tk.access_token)throw new Error("token");
  const h={Authorization:"Bearer "+tk.access_token},du=await(await fetch("https://discord.com/api/users/@me",{headers:h})).json();if(!du.id)throw new Error("user");
  if(E.GUILD_ID){const g=await(await fetch("https://discord.com/api/users/@me/guilds",{headers:h})).json();if(!Array.isArray(g)||!g.some(x=>x.id===E.GUILD_ID))return new Response("You must be a member of the department Discord server to log in.",{status:403})}
  const hd=new Headers({Location:"/"});hd.append("Set-Cookie",ck("sahp",sign({id:du.id,username:du.username,exp:Date.now()+30*864e5}),30*86400));hd.append("Set-Cookie",ck("st","",0));return new Response(null,{status:302,headers:hd})}catch(e){return new Response("Discord login failed. Go back and try again.",{status:400})}}
 if(P==="/auth/logout"){return new Response(null,{status:302,headers:{Location:"/","Set-Cookie":ck("sahp","",0)}})}
 const store=getStore({name:"sahp",consistency:"strong"});
 const D={reqs:[],shifts:[],profiles:[],ann:[],cfg:null,...(await store.get("data",{type:"json"})||{})};
 const save=()=>store.setJSON("data",D);
 if(P==="/api/me")return J(u?{auth:{id:u.id,username:u.username},profile:prof(D,u.id)||null}:{auth:null});
 if(!u)return bad(401,"Sign in with Discord first.");
 if(P==="/api/cfg"){if(M==="GET")return J(D.cfg);if(M==="PUT"){if(!high(D,u))return bad(403);D.cfg=await req.json();await save();return J({ok:1})}}
 const m=P.match(/^\/api\/data\/(reqs|shifts|profiles|ann)(?:\/([\w-]+))?$/);if(!m)return bad(404,"Not found");
 const c=m[1],id=m[2],me=prof(D,u.id);
 if(M==="GET"){if(c!=="profiles"&&!me)return bad(403,"Complete your profile first.");return J(c==="reqs"?D.reqs.filter(x=>x.by===u.id||canRev(D,u,x)):D[c])}
 if(M==="DELETE"){if(c==="profiles"||!id)return bad(404);if(!high(D,u))return bad(403);D[c]=D[c].filter(x=>x.id!==id);await save();return J({ok:1})}
 if(M!=="PUT"||!id)return bad(405);
 const b=await req.json().catch(()=>({}));
 if(c==="profiles"){
  if(id===u.id){const rank=RANKS.includes(b.rank)?b.rank:null,name=cl(b.name,60),badge=cl(b.badge,20),call=cl(b.call,20);
   if(!rank||!name||!badge||!call)return bad(400,"Fill in name, rank, badge number and callsign.");
   if(D.profiles.filter(p=>p.rank===rank&&p.id!==u.id).length>=SLOTS[rank])return bad(400,rank+" has no open slots.");
   if(D.profiles.some(p=>p.id!==u.id&&p.call.toLowerCase()===call.toLowerCase()))return bad(400,"That callsign is already in use.");
   const old=me,approved=OWN.includes(u.id)||RANKS.indexOf(rank)<HIGH||!!(old&&old.approved&&old.rank===rank);
   const p={id:u.id,discord:u.username,name,rank,badge,call,swat:b.swat?"1":"",pos:cl(b.pos,60),approved};
   if(old)Object.assign(old,p);else D.profiles.push(p)}
  else if(high(D,u)){const old=prof(D,id);if(!old)return bad(404,"No such profile");if(b.approved===true)old.approved=true;if(RANKS.includes(b.rank)&&b.rank!==old.rank){old.rank=b.rank;old.approved=RANKS.indexOf(b.rank)<HIGH}}
  else return bad(403)}
 else{if(!me)return bad(403,"Complete your profile first.");
  if(c==="reqs"){const old=D.reqs.find(x=>x.id===id);
   if(!old){if(!/^q\d+$/.test(id)||!TYPES.includes(b.type))return bad(400,"Bad request");D.reqs.unshift({id,type:b.type,name:cl(b.name,60)||me.name,badge:cl(b.badge,20)||me.badge,call:cl(b.call,20)||me.call,rank:RANKS.includes(b.rank)?b.rank:me.rank,f:b.f&&typeof b.f==="object"?b.f:{},by:u.id,discord:u.username,status:"Pending",at:new Date().toISOString(),unread:false,hist:[]})}
   else if(canRev(D,u,old)){if(STATUS.includes(b.status))old.status=b.status;old.unread=!!b.unread;if(Array.isArray(b.hist))old.hist=b.hist.slice(-50);old.reviewer=cl(b.reviewer,60)}
   else if(old.by===u.id)old.unread=false;else return bad(403)}
  else if(c==="shifts"){const old=D.shifts.find(x=>x.id===id);
   if(!old){if(!/^h\d+$/.test(id))return bad(400,"Bad request");if(D.shifts.some(x=>x.by===u.id&&!x.end))return bad(400,"You are already clocked in.");D.shifts.unshift({id,by:u.id,name:me.name,rank:me.rank,call:me.call,badge:me.badge,discord:u.username,start:new Date().toISOString(),end:null,status:"Pending"})}
   else{if(old.by===u.id&&!old.end&&b.end)old.end=new Date().toISOString();if(high(D,u)&&["Pending","Approved","Denied"].includes(b.status))old.status=b.status}}
  else if(c==="ann"){if(!high(D,u))return bad(403,"Only Assistant Chief and above can post announcements.");const old=D.ann.find(x=>x.id===id),a={id,d:cl(b.d,10),t:cl(b.t,120),b:cl(b.b,2000)};if(old)Object.assign(old,a);else{D.ann.unshift(a);
    if(E.DISCORD_WEBHOOK_URL)await fetch(E.DISCORD_WEBHOOK_URL,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({content:("**"+a.t+"**\n"+a.b).slice(0,1900)})}).catch(()=>{})}}}
 await save();return J({ok:1})};
export const config={path:["/api/*","/auth/*"]};
