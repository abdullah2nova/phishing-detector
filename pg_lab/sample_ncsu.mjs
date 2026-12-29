// Recreate the private sample from the pinned research release. Node 24+.
import {readFileSync,writeFileSync} from "node:fs";
import {createHash} from "node:crypto";
function derive(source){
  const recordCounts={},counts={arabic:0,latin:0,other:0},unique=new Set();
  let field="",row=[],quoted=false,records=0,header=false;
  const accept=()=>{
    if(!header){if(row.join(",")!=="messageID,objectID,destination number,message,time,error in time")throw Error("Unexpected header");header=true;return;}
    const n=row.length;recordCounts[n]=(recordCounts[n]||0)+1;
    if(n!==7)throw Error("Unexpected record shape");
    records++;
    const text=row[3].normalize("NFKC");
    const ar=(text.match(/[\p{Script=Arabic}&&\p{L}]/gv)||[]).length;
    // Require ASCII Latin letters only; remove names/URLs/numbers before dedup.
    const latin=(text.match(/[A-Za-z]/g)||[]).length;
    const other=[...text].some(c=>/\p{L}/u.test(c)&&!/[A-Za-z]/.test(c));
    if(ar>=3){counts.arabic++;return;}
    if(latin<3||other){counts.other++;return;}
    counts.latin++;
    const masked=text.replace(/\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b/gi," EMAILTOKEN ").replace(/(?:https?:\/\/|www\.)[^\s<>]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s<>]*)?/gi," URLTOKEN ").replace(/\p{Decimal_Number}+(?:[\s()+.,-]*\p{Decimal_Number}+)*/gu," NUMTOKEN ").replace(/\s+/g," ").trim();
    if(masked)unique.add(masked);
  }
  for(let i=0;i<source.length;i++){
    const c=source[i];
    if(quoted){if(c==='"'){if(source[i+1]==='"'){field+='"';i++;}else quoted=false;}else field+=c;continue;}
    if(c==='"'&&field===""){quoted=true;continue;}
    if(c===","){row.push(field);field="";continue;}
    if(c==="\n"){row.push(field.replace(/\r$/,""));accept();row=[];field="";continue;}
    field+=c;
  }
  if(quoted||row.length||field)throw Error("Unterminated CSV record");
  function h(s){let x=2166136261;for(let i=0;i<s.length;i++)x=Math.imul(x^s.charCodeAt(i),16777619)>>>0;return x;}
  const sample=[...unique].map(t=>[h(t),t]).sort((x,y)=>x[0]-y[0]||(x[1]<y[1]?-1:x[1]>y[1]?1:0)).slice(0,2400).map(x=>JSON.stringify({language:"latin",text:x[1]})).join("\n")+"\n";
  return {sample,summary:{records,recordCounts,counts,uniqueLatin:unique.size}};
}
const [input,output]=process.argv.slice(2);
if(!input||!output)throw Error("Usage: node pg_lab/sample_ncsu.mjs INPUT.csv PRIVATE.jsonl");
const bytes=readFileSync(input);
const blob=createHash("sha1").update("blob "+bytes.length+"\0").update(bytes).digest("hex");
if(blob!=="cc997c305ea6fba930fdeb314b80a35688f8869c")throw Error("Unexpected source blob");
const {sample,summary}=derive(bytes.toString("utf8"));
const sha=createHash("sha256").update(sample).digest("hex");
writeFileSync(output,sample,{flag:"wx",mode:0o600});
console.log(JSON.stringify({summary,sha},null,2));
