(() => {
  const questions = Array.from(document.querySelectorAll('fieldset[aria-labelledby]'));
  if (!questions.length) return;
  const form = questions[0].form;
  const controls = document.createElement('section');
  controls.innerHTML = '<div class="row"><button type="button">Anterior</button><button type="button">Próxima</button></div><button type="button">Revisar todas as perguntas</button><p><label><input type="checkbox" checked> Avançar ao clicar em uma resposta</label></p>';
  const [prev,next,review] = controls.querySelectorAll('button');
  const advance = controls.querySelector('input');
  const final = form.querySelector('section');
  form.insertBefore(controls,final);
  let index = 0;
  function show(n,focus=true) {
    index=n;
    questions.forEach((q,i)=>{q.hidden=i!==n});
    final.hidden=true;
    prev.disabled=n===0;
    next.textContent=n===questions.length-1?'Revisar e enviar':'Próxima';
    const q=questions[n];
    q.tabIndex=-1;
    if (focus) { q.focus({preventScroll:true}); q.scrollIntoView({block:'center'}); }
  }
  function all() {
    controls.hidden=true;
    questions.forEach(q=>q.hidden=false);
    final.hidden=false;
    const empty=questions.find(q=>!q.querySelector(':checked'));
    (empty||final).scrollIntoView({block:'center'});
    (empty||final).querySelector('input').focus({preventScroll:true});
  }
  function step() {
    if(!questions[index].querySelector(':checked')) {
      questions[index].querySelector('input').reportValidity();
      return;
    }
    if(index===questions.length-1) all();
    else show(index+1);
  }
  next.onclick=step;
  prev.onclick=()=>show(Math.max(0,index-1));
  review.onclick=all;
  questions.forEach((q,i)=>q.addEventListener('click',e=>{
    if(e.target.type==='radio' && advance.checked && !controls.hidden && i===index && e.detail>0) step();
  }));
  show(0,false);
})();
