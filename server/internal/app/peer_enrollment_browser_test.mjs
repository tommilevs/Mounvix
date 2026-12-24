import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import test from "node:test";

const source=readFileSync(new URL("./peer_enrollment_routes.go",import.meta.url),"utf8");
const literal=source.match(/^const peerEnrollJS\s*=\s*("(?:[^"\\]|\\.)*")$/m);
assert.ok(literal,"browser module literal");
const script=JSON.parse(literal[1]);
function fixture(){
 const ids=["peer","approved","display","code","status","create","confirm","revoke","list","copy"];
 const els=Object.fromEntries(ids.map(id=>[id,{value:"",checked:false,textContent:"",events:{},addEventListener(n,f){this.events[n]=f;}}]));
 const events={}, calls=[], copies=[];
 const document={hidden:false,getElementById(id){return els[id];},querySelector(){return {content:"fixture-csrf"};},addEventListener(n,f){events[n]=f;}};
 const token="mounvix-enroll-v1.fixture-only";
 const navigator={clipboard:{async writeText(v){copies.push(v);}}};
 const window={addEventListener(n,f){events[n]=f;}};
 let next={Details:{Peer:"fixture-peer"},DisplayCode:token};
 vm.runInNewContext(script,{document,navigator,window,fetch:async(url,opt)=>{calls.push({url,opt});return {ok:true,json:async()=>next};},setTimeout:()=>1,clearTimeout:()=>{}});
 return {els,events,calls,copies,document,token,response(v){next=v;}};
}
test("explicit create displays only response code and redacted status; copy clears",async()=>{
 const x=fixture();x.els.peer.value="fixture-peer";x.els.approved.checked=true;
 await x.els.create.events.click();
 assert.equal(x.calls[0].url,"create");
 assert.equal(x.calls[0].opt.credentials,"same-origin");
 assert.equal(x.calls[0].opt.cache,"no-store");
 assert.equal(x.calls[0].opt.headers["X-CSRF-Token"],"fixture-csrf");
 assert.deepEqual(JSON.parse(x.calls[0].opt.body),{peer:"fixture-peer",approve:true});
 assert.equal(x.els.display.value,x.token);
 assert.ok(!x.els.status.textContent.includes(x.token));
 assert.equal(x.els.approved.checked,false);
 await x.els.copy.events.click();
 assert.deepEqual(x.copies,[x.token]);assert.equal(x.els.display.value,"");
});
test("confirmation only in POST body and visibility clears display",async()=>{
 const x=fixture();x.els.peer.value="fixture-peer";x.els.code.value=x.token;x.els.approved.checked=true;x.response({Peer:"fixture-peer"});
 await x.els.confirm.events.click();
 assert.equal(x.calls[0].url,"confirm");
 assert.deepEqual(JSON.parse(x.calls[0].opt.body),{peer:"fixture-peer",code:x.token,approve:true});
 assert.equal(x.els.code.value,"");assert.ok(!x.els.status.textContent.includes(x.token));
 x.els.display.value=x.token;x.els.code.value=x.token;x.document.hidden=true;x.events.visibilitychange();
 assert.equal(x.els.display.value,"");assert.equal(x.els.code.value,"");
});
