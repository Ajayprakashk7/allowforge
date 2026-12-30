"use strict";
const byId=id=>document.getElementById(id);
document.querySelectorAll('button.copy').forEach(button=>{
  button.hidden=false;
  button.addEventListener('click',async()=>{
    const value=button.parentElement.querySelector('code').textContent;
    try{await navigator.clipboard.writeText(value);button.textContent='Copied';}
    catch{button.textContent='Select the text to copy';}
    setTimeout(()=>{button.textContent='Copy'},2200);
  });
});
async function refresh(){
  let metadata;
  try{const response=await fetch('./metadata.json',{cache:'no-cache'});if(!response.ok)throw Error('snapshot');metadata=await response.json();}
  catch{byId('freshness').textContent='Published snapshot • metadata unavailable';return;}
  const endpoint='https://api.github.com/repos/'+encodeURIComponent(metadata.owner)+'/'+encodeURIComponent(metadata.repo);
  const repoUrl='https://github.com/'+metadata.owner+'/'+metadata.repo;
  const request=async path=>{const response=await fetch(endpoint+path,{headers:{Accept:'application/vnd.github+json'},credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(7000)});if(!response.ok)throw Error(response.status);return response.json();};
  const results=await Promise.allSettled([request(''),request('/releases/latest'),request('/commits/'+encodeURIComponent(metadata.branch))]);
  let count=0;
  const [repo,release,commit]=results;
  if(repo.status==='fulfilled'&&Number.isSafeInteger(repo.value.stargazers_count)&&Number.isSafeInteger(repo.value.forks_count)){
    byId('activity').textContent=repo.value.stargazers_count+' stars / '+repo.value.forks_count+' forks';count++;
  }
  if(release.status==='fulfilled'&&typeof release.value.tag_name==='string'&&release.value.tag_name.length<=128){
    byId('release').textContent=release.value.tag_name;byId('release').href=repoUrl+'/releases/tag/'+encodeURIComponent(release.value.tag_name);count++;
  }
  if(commit.status==='fulfilled'&&/^[a-f0-9]{40}$/.test(commit.value.sha)&&/^\d{4}-\d{2}-\d{2}T/.test(commit.value.commit?.committer?.date)){
    const sha=commit.value.sha,date=commit.value.commit.committer.date;
    byId('commit').textContent=sha.slice(0,8);byId('commit').href=repoUrl+'/commit/'+sha;byId('source-date').textContent=date.slice(0,10);byId('source-date').dateTime=date;count++;
  }
  byId('freshness').textContent=count===3?'Live GitHub metadata • examples and documentation are pinned to '+metadata.sha.slice(0,8):count===0?'Published snapshot • live metadata unavailable':'Partially refreshed • unavailable fields retain published snapshot';
}
refresh();
const replayButton=document.querySelector('.replay');replayButton.hidden=false;
let replayTimeline;
const reduced=matchMedia('(prefers-reduced-motion: reduce)');
replayButton.addEventListener('click',()=>{
  if(replayTimeline){replayTimeline.progress(1);replayTimeline.kill();}
  if(!window.gsap||reduced.matches)return;
  replayTimeline=gsap.timeline({defaults:{duration:.6,ease:'power2.out'}});
  replayTimeline.fromTo('.bar-before',{scaleX:0},{scaleX:1,clearProps:'transform'}).fromTo('.bar-after',{scaleX:0},{scaleX:1,clearProps:'transform'},'.1').fromTo('.proof',{opacity:.25},{opacity:1,clearProps:'opacity'},'-.2');
});
reduced.addEventListener('change',()=>{if(replayTimeline){replayTimeline.progress(1);replayTimeline.kill();}});
