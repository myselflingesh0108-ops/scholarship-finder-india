(function(){
  var s=document.getElementById('splash');
  if(s){
    if(sessionStorage.getItem('sfi_seen')){s.remove()}
    else{sessionStorage.setItem('sfi_seen','1');setTimeout(function(){s.classList.add('hide');setTimeout(function(){s.remove()},800)},2600);s.onclick=function(){s.classList.add('hide')}}
  }
  var b=document.getElementById('burger'),l=document.getElementById('links');
  if(b)b.onclick=function(){l.classList.toggle('open')};
})();
