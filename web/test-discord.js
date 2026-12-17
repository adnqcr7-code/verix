const test=require("node:test");
const assert=require("node:assert/strict");
const discord=require("./api/discord");
const report=require("./api/v1/report");
const admin=require("./api/v1/admin");
const {limits}=require("./lib/report-limits");
const {createStore}=require("./lib/store");
const {verify,signed}=require("./lib/identity");
const origin="https://site.test";
const uid="803511102246789123";
const key="s".repeat(48);
function call(handler,query="",{method="GET",cookie="",body,ip="10.0.0.1",headers={}}={}){
  const res={headers:{},setHeader(k,v){this.headers[k]=v;},status(code){this.code=code;return this;},
    json(data){this.data=data;},end(){}};
  const req={method,url:"/api/discord"+query,body,headers:{"x-real-ip":ip,host:"site.test",cookie,origin,
    "content-type":"application/json",...headers}};
  return handler(req,res).then(()=>res);
}
test("Discord state, minimal scope, privacy, session expiry, report bans, guest fallback",async t=>{
  delete process.env.DISCORD_CLIENT_ID;
  assert.equal((await call(discord)).data.enabled,false);
  Object.assign(process.env,{DISCORD_CLIENT_ID:uid,DISCORD_CLIENT_SECRET:"fake",VERIX_ORIGIN:origin,
    VERIX_SESSION_SECRET:key,VERIX_ADMIN_TOKEN:"a".repeat(40)});
  const login=await call(discord,"?action=login");
  const url=new URL(login.headers.Location);
  assert.equal(url.origin,"https://discord.com");
  assert.equal(url.searchParams.get("scope"),"identify");
  assert.equal(url.searchParams.get("redirect_uri"),origin+"/api/discord?action=callback");
  const state=login.headers["Set-Cookie"].split(";")[0];
  const fetch=t.mock.method(global,"fetch",async path=>({ok:true,json:async()=>path.endsWith("/token")?
    {access_token:"example",scope:"identify"}:{id:uid}}));
  const invalid=await call(discord,"?action=callback&state=no&code=fake",{cookie:state});
  assert.match(invalid.headers.Location,/failed/);
  assert.equal(fetch.mock.callCount(),0);
  const callback=await call(discord,"?action=callback&code=fake&state="+url.searchParams.get("state"),{cookie:state});
  const session=callback.headers["Set-Cookie"][1];
  assert.match(session,/Secure; HttpOnly; SameSite=Lax/);
  assert.ok(!session.includes(uid));
  const cookie=session.split(";")[0];
  assert.ok((await call(discord,"",{cookie})).data.signedIn);
  assert.ok(!(await call(discord,"",{cookie:cookie+"a"})).data.signedIn);
  assert.ok(!verify({headers:{cookie:"__Host-vx-session="+signed(key,"session","a".repeat(64),-30)}},"session"));
  const store=createStore({VERIX_ALLOW_MEMORY_STORE:"1"});
  report.__setStoreForTest(store);admin.__setStoreForTest(store);
  const submit=(ip,id,cookieValue=cookie)=>call(report,"",{method:"POST",ip,cookie:cookieValue,body:{
    discord_id:id,reason_category:"other",description:"A synthetic message for testing reviewer actions.",
    evidence_note:"A synthetic record for this test."}});
  const first=await submit("10.0.0.2","111111111111111111");
  assert.equal(first.code,201);
  assert.ok(!JSON.stringify(first.data).includes("reporter_key"));
  const record=await store.getRecord("reports",first.data.case_id);
  assert.ok(record.reporter_key);
  assert.ok(!JSON.stringify(record).includes(uid));
  const reject=(id,extra)=>call(admin,"",{method:"POST",headers:{authorization:"Bearer "+process.env.VERIX_ADMIN_TOKEN},
    body:{action:"reject",case_id:id,...extra}});
  assert.equal((await reject(first.data.case_id)).code,200);
  const second=await submit("10.0.0.3","222222222222222222");
  assert.equal(second.code,201);
  assert.equal((await reject(second.data.case_id,{confirm_abuse:true})).code,400);
  assert.equal((await reject(second.data.case_id,{confirm_abuse:true,note:"Confirmed coordinated fabricated evidence."})).code,200);
  assert.equal((await submit("10.0.0.4","333333333333333333")).code,429);
  assert.equal((await submit("10.0.0.3","333333333333333333","")).code,429);
  assert.equal((await submit("10.0.0.5","333333333333333333","")).code,201);
  const logout=await call(discord,"?action=logout",{method:"POST",cookie});
  assert.match(logout.headers["Set-Cookie"],/Max-Age=0/);
  assert.equal((await call(discord,"?action=logout",{method:"POST",headers:{origin:"https://other.test"}})).code,403);
});
test("shared target quotas, hourly budgets and expiry",async()=>{
  let time=10;
  const l=limits(null,()=>time);
  assert.equal(await l.reserve("a","user","target"),0);
  assert.equal(await l.reserve("b","user","target"),0);
  assert.equal(await l.reserve("c","user","target"),86400);
  for(let i=0;i<3;i++)assert.equal(await l.reserve("a","user",String(i)),0);
  assert.equal(await l.reserve("c","user","different"),3600);
  time+=3600000;
  assert.equal(await l.reserve("c","user","different"),0);
  await l.pause({source_ip_hash:"a",reporter_key:"user"});
  time+=3600000;
  assert.equal(await l.reserve("a",null,"different"),0);
  assert.ok(await l.reserve("c","user","different")>0);
  time+=7*86400000;
  assert.equal(await l.reserve("a","user","target"),0);
});
