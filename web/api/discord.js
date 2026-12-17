"use strict";
const crypto=require("node:crypto");
const {apiHeaders,rateLimit,clientIp}=require("../lib/security");
const {settings,header,mac,signed,verify}=require("../lib/identity");
const base="https://discord.com";
const stateCookie="__Host-vx-state", session="__Host-vx-session";
async function discord(path,options){
  const result=await fetch(base+path,{...options,redirect:"error",signal:AbortSignal.timeout(4500)});
  if(!result.ok)throw Error("Discord unavailable");
  return result.json();
}
module.exports=async function(req,res){
  apiHeaders(res);
  const cfg=settings();
  const params=new URL(req.url,"https://local.invalid").searchParams;
  const action=params.get("action");
  const go=location=>{res.setHeader("Location",location);res.status(303).end();};
  if(action==="logout"&&req.method==="POST"){
    if(!cfg||req.headers.origin!==cfg.origin)return res.status(403).json({});
    res.setHeader("Set-Cookie",header(session,"",0));
    return res.status(200).json({ok:true});
  }
  if(req.method!=="GET")return res.status(405).json({});
  if(!action)return res.status(200).json({enabled:!!cfg,signedIn:!!verify(req,"session")});
  if(!cfg)return res.status(503).json({error:"Discord login is not configured"});
  if(!rateLimit("discord:"+clientIp(req),30,60000))return res.status(429).json({});
  if(action==="login"){
    if(req.headers.host!==new URL(cfg.origin).host)return res.status(403).json({});
    const state=crypto.randomBytes(32).toString("hex");
    res.setHeader("Set-Cookie",header(stateCookie,signed(cfg.key,"state",state,600),600));
    return go(base+"/oauth2/authorize?"+new URLSearchParams({client_id:cfg.id,scope:"identify",
      response_type:"code",redirect_uri:cfg.redirect,state}));
  }
  if(action!=="callback")return res.status(404).json({});
  const clear=header(stateCookie,"",0);
  res.setHeader("Set-Cookie",clear);
  const code=params.get("code"),state=verify(req,"state");
  if(!state||state!==params.get("state")||!code||code.length>512)
    return go("/report.html?login=failed");
  try{
    const auth=await discord("/api/v10/oauth2/token",{method:"POST",
      headers:{"Content-Type":"application/x-www-form-urlencoded"},
      body:new URLSearchParams({client_id:cfg.id,client_secret:cfg.secret,code,
        grant_type:"authorization_code",redirect_uri:cfg.redirect})});
    if(!auth.access_token||auth.scope!=="identify")throw Error("Invalid grant");
    const user=await discord("/api/v10/users/@me",{headers:{Authorization:"Bearer "+auth.access_token}});
    if(!/^\d{17,20}$/.test(user.id))throw Error("Invalid account");
    const alias=mac(cfg.key,"reporter:"+user.id);
    res.setHeader("Set-Cookie",[clear,header(session,signed(cfg.key,"session",alias,86400),86400)]);
    return go("/report.html");
  }catch{return go("/report.html?login=failed");}
};
