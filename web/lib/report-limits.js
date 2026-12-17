"use strict";
// Check all buckets and increment together so separate function instances agree.
const script=`
local wait=0
for i,k in ipairs(KEYS) do
  local count=tonumber(redis.call("GET",k) or "0")
  if count>=tonumber(ARGV[2*i-1]) then
    wait=math.max(wait,redis.call("TTL",k),1)
  end
end
if wait>0 then return wait end
for i,k in ipairs(KEYS) do
  if tonumber(ARGV[2*i])>0 and redis.call("INCR",k)==1 then
    redis.call("EXPIRE",k,tonumber(ARGV[2*i]))
  end
end
return 0`;
function limits(command,now=Date.now){
  const memory=new Map();
  const prefix="verix:reports:limit:";
  return {
    async reserve(ip,account,target){
      const buckets=[["ip:"+ip,5,3600],["ip:"+ip+":"+target,2,86400],["pause:ip:"+ip,1,0]];
      if(account)buckets.push(["user:"+account,5,3600],["user:"+account+":"+target,2,86400],
        ["pause:user:"+account,1,0]);
      if(command){
        const result=await command("EVAL",script,buckets.length,...buckets.map(([k])=>prefix+k),
          ...buckets.flatMap(([,max,ttl])=>[max,ttl]));
        if(!Number.isInteger(result)||result<0)throw Error("Quota unavailable");
        return result;
      }
      const time=now();
      for(const [k,v] of memory)if(v.end<=time)memory.delete(k);
      let wait=0;
      for(const [k,max] of buckets){
        const v=memory.get(k);
        if(v?.count>=max)wait=Math.max(wait,Math.ceil((v.end-time)/1000));
      }
      if(!wait)for(const [k,,ttl] of buckets)if(ttl){
        const v=memory.get(k)||{count:0,end:time+ttl*1000};
        v.count++;
        memory.set(k,v);
      }
      return wait;
    },
    async pause(report){
      const entries=[];
      if(report.reporter_key)entries.push(["pause:user:"+report.reporter_key,7*86400]);
      if(report.source_ip_hash)entries.push(["pause:ip:"+report.source_ip_hash,3600]);
      if(!entries.length)throw Error("Missing source");
      for(const [k,ttl] of entries){
        if(command){
          if(await command("SET",prefix+k,"1","EX",ttl)!=="OK")throw Error("Pause unavailable");
        }else memory.set(k,{count:1,end:now()+ttl*1000});
      }
    }
  };
}
module.exports={limits};
