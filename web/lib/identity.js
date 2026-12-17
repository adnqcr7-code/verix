"use strict";
const crypto=require("node:crypto");
function settings(){
  const {DISCORD_CLIENT_ID:id,DISCORD_CLIENT_SECRET:secret,VERIX_ORIGIN:origin,
    VERIX_SESSION_SECRET:key}=process.env;
  if(!/^\d{17,20}$/.test(id)||!secret||!key||key.length<32||!origin)return null;
  try{
    const url=new URL(origin);
    if(url.protocol!=="https:"||url.origin!==origin)return null;
    return {id,secret,origin,key,redirect:origin+"/api/discord?action=callback"};
  }catch{return null;}
}
function cookie(req,name){
  return (req.headers.cookie||"").split(/;\s*/).find(x=>x.startsWith(name+"="))?.slice(name.length+1)||"";
}
function header(name,value,seconds){
  return name+"="+value+"; Path=/; Max-Age="+seconds+"; Secure; HttpOnly; SameSite=Lax";
}
function mac(key,data){
  return crypto.createHmac("sha256",key).update(data).digest("hex");
}
function signed(key,kind,value,seconds){
  const data=value+"."+(Date.now()+seconds*1000);
  return data+"."+mac(key,kind+":"+data);
}
function verify(req,kind){
  const cfg=settings();
  if(!cfg)return null;
  const raw=cookie(req,"__Host-vx-"+kind);
  if(!/^[a-f0-9]{64}\.\d{13}\.[a-f0-9]{64}$/.test(raw))return null;
  const [value,expires,signature]=raw.split(".");
  const expected=mac(cfg.key,kind+":"+value+"."+expires);
  return Number(expires)>Date.now()&&crypto.timingSafeEqual(Buffer.from(signature),Buffer.from(expected))?value:null;
}
module.exports={settings,header,mac,signed,verify};
