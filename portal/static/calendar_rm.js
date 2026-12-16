
(()=>{
const root=document.getElementById('rmcal'),today=root.dataset.now,grid=root.querySelector('.days'),list=root.querySelector('.daylist'),events=[...root.querySelectorAll('[data-day]')];
const pad=n=>String(n).padStart(2,'0'),format=new Intl.DateTimeFormat('pt-BR',{month:'long',year:'numeric'});
let selected=today;
function draw(focus=false){
const [y,m,d]=selected.split('-').map(Number),first=new Date(y,m-1,1),title=format.format(first);
root.querySelector('strong').textContent=title[0].toUpperCase()+title.slice(1);
grid.replaceChildren();
for(const label of ['Dom','Seg','Ter','Qua','Qui','Sex','Sáb']){const el=document.createElement('span');el.textContent=label;grid.append(el)}
for(let i=1;i<=new Date(y,m,0).getDate();i++){
const key=y+'-'+pad(m)+'-'+pad(i),b=document.createElement('button'),count=events.filter(e=>e.dataset.day===key).length;
b.type='button';b.textContent=i;
if(i===1)b.style.gridColumnStart=first.getDay()+1;
if(count)b.className='busy';
if(key===today)b.setAttribute('aria-current','date');
b.setAttribute('aria-label',i+' de '+title+' · '+count+' agendamento(s)');
b.setAttribute('aria-pressed',String(i===d));b.onclick=()=>{selected=key;draw(true)};grid.append(b);
if(focus&&i===d)b.focus({preventScroll:true});
}
const matches=events.filter(e=>e.dataset.day===selected);
list.textContent=pad(d)+'/'+pad(m)+(matches.length?' · Compromissos':' · Nenhum compromisso agendado.');
for(const e of matches){const a=document.createElement('a');a.href=root.dataset.base+'#rm-ticket-'+e.dataset.id;a.textContent=e.textContent;list.append(a)}
}
root.querySelectorAll('.calbar button').forEach((btn,index)=>btn.onclick=()=>{
const [y,m]=selected.split('-').map(Number),next=new Date(y,m-1+index-1,1);
selected=index===1?today:next.getFullYear()+'-'+pad(next.getMonth()+1)+'-01';draw();
});
draw();root.hidden=false;
})();
