/* Divvy core logic, shared by the page (divvy.html) and the Worker (src/worker.js).
   Changing anything here changes every future daily puzzle, so edit with care. */
var CAP = 99999, MOVES = 5;
function rng32(a){return function(){a|=0;a=a+0x6D2B79F5|0;var t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296;};}
function apply(v,op,n){
  if(op==='+'){var a=v+n;return a<=CAP?a:null;}
  if(op==='-'){var s=v-n;return s>=1?s:null;}
  if(op==='*'){var m=v*n;return (n>1&&m<=CAP)?m:null;}
  if(op==='/'){return (n>1&&v%n===0)?v/n:null;}
  return null;
}
var OPS=['+','-','*','/'];
function explore(start,n){
  var dist={},ways={},par={};dist[start]=0;ways[start]=1;var frontier=[start];
  for(var d=1;d<=MOVES;d++){
    var found={},order=[];
    frontier.forEach(function(v){OPS.forEach(function(op){
      var w=apply(v,op,n);if(w===null||dist[w]!==undefined)return;
      if(found[w]===undefined){found[w]=0;order.push(w);par[w]={from:v,op:op};}
      found[w]+=ways[v];
    });});
    order.forEach(function(w){dist[w]=d;ways[w]=found[w];});
    frontier=order;
  }
  return {dist:dist,ways:ways,par:par};
}
/* A route is varied when no key is used more than twice, two or three moves are add or subtract,
   and it switches between add/subtract and multiply/divide at least twice. */
function varied(ops){
  var c={'+':0,'-':0,'*':0,'/':0},sw=0;
  ops.forEach(function(o,i){c[o]++;if(i&&((o==='+'||o==='-')!==(ops[i-1]==='+'||ops[i-1]==='-')))sw++;});
  var adds=c['+']+c['-'];
  return Math.max(c['+'],c['-'],c['*'],c['/'])<=2&&adds>=2&&adds<=3&&sw>=2;
}
var INV={'+':'-','-':'+','*':'/','/':'*'};
function makePuzzle(seed,weekend){
  var r=rng32(seed);
  var n=weekend?10+Math.floor(r()*4):2+Math.floor(r()*8);
  var up=r()<0.5;
  for(var tries=0;tries<1500;tries++){
    if(tries&&tries%40===0)n=weekend?10+Math.floor(r()*4):2+Math.floor(r()*8);
    var big=100+Math.floor(r()*9900);
    var ex=explore(big,n),picks=[];
    for(var k in ex.dist){
      var t=+k;
      if(ex.dist[k]!==MOVES||ex.ways[k]!==1||t>=100||t<2)continue;
      var ops=[],v=t;while(v!==big){ops.unshift(ex.par[v].op);v=ex.par[v].from;}
      if(varied(ops))picks.push({t:t,ops:ops});
    }
    if(!picks.length)continue;
    picks.sort(function(a,b){return a.t-b.t;});
    var p=picks[Math.floor(r()*picks.length)];
    var sol=up?p.ops.slice().reverse().map(function(o){return INV[o];}):p.ops;
    return {n:n,up:up,start:up?p.t:big,target:up?big:p.t,solution:sol};
  }
  return {n:3,up:false,start:861,target:90,solution:['+','/','/','-','-']};
}

/* The daily puzzle follows the calendar in this time zone, for every player everywhere. */
var TZ='America/New_York';
var LAUNCH_KEY='2026-12-07';
/* "YYYY-MM-DD" for the given instant in Eastern time. */
function easternKey(now){
  var p=new Intl.DateTimeFormat('en-CA',{timeZone:TZ,year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(now||new Date());
  var g=function(t){return p.find(function(x){return x.type===t;}).value;};
  return g('year')+'-'+g('month')+'-'+g('day');
}
function keyToUTC(key){var a=key.split('-').map(Number);return Date.UTC(a[0],a[1]-1,a[2]);}
function shiftKey(key,days){var d=new Date(keyToUTC(key)+days*86400000);return d.toISOString().slice(0,10);}
/* Everything about one day's puzzle, from its date key alone (same seed the game has used since launch). */
function daily(key){
  var a=key.split('-').map(Number);
  var wd=new Date(keyToUTC(key)).getUTCDay();
  var weekend=wd===0||wd===6;
  return {date:key,dayNo:Math.round((keyToUTC(key)-keyToUTC(LAUNCH_KEY))/86400000)+1,weekend:weekend,
          puzzle:makePuzzle(a[0]*10000+a[1]*100+a[2],weekend)};
}

export {CAP,MOVES,OPS,apply,makePuzzle,easternKey,shiftKey,daily};
