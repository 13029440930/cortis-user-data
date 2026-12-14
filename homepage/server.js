const http=require('http'),fs=require('fs');
const PORT=process.env.PORT||3000;
const GH='https://api.github.com/repos/13029440930/cortis-user-data/contents/homepage/contacts.json';
async function gh(method,body){
  const r=await fetch(GH,{method,headers:{Authorization:'Bearer '+process.env.GITHUB_TOKEN,Accept:'application/vnd.github+json','User-Agent':'homepage'},body:body?JSON.stringify(body):undefined});
  if(!r.ok) throw new Error('github '+r.status);
  return r.json();
}
http.createServer(async(req,res)=>{
  try{
    if(req.url.startsWith('/api/contacts')&&req.method==='GET'){
      const r=await fetch('https://raw.githubusercontent.com/13029440930/cortis-user-data/main/homepage/contacts.json?t='+Date.now());
      res.writeHead(200,{'Content-Type':'application/json'});res.end(await r.text());return;
    }
    if(req.url.startsWith('/api/contacts')&&req.method==='POST'){
      let b='';req.on('data',c=>b+=c);req.on('end',async()=>{
        try{
          const v=JSON.parse(b);
          if(!process.env.ADMIN_PASSWORD||v.password!==process.env.ADMIN_PASSWORD){res.writeHead(401,{'Content-Type':'application/json'});res.end('{"ok":false,"error":"密码不对"}');return;}
          const cur=await gh('GET');
          const data={wx:v.wx||'',qq:v.qq||'',mail:v.mail||''};
          await gh('PUT',{message:'Update contacts',content:Buffer.from(JSON.stringify(data,null,2)).toString('base64'),sha:cur.sha});
          res.writeHead(200,{'Content-Type':'application/json'});res.end('{"ok":true}');
        }catch(e){res.writeHead(500,{'Content-Type':'application/json'});res.end(JSON.stringify({ok:false,error:String(e)}));}
      });return;
    }
    res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});res.end(fs.readFileSync(req.url.startsWith('/workbench')?'workbench.html':'index.html'));
  }catch(e){res.writeHead(500);res.end('error');}
}).listen(PORT,'0.0.0.0',()=>console.log('live',PORT));
