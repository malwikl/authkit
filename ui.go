package authkit

import (
	"html/template"
	"net/http"
)

// UIConfig customizes the small reference authentication UI. Apps can replace it
// entirely and call the same /auth/* HTTP API from their own frontend.
type UIConfig struct {
	ApplicationName string
	HelpURL         string
	AccentColor     string
	CSS             string
}

// UIHandler returns an adaptable, standalone sign-in and account management UI.
// It expects Provider.Handler() to be mounted at /auth/.
func UIHandler(config UIConfig) http.Handler {
	if config.ApplicationName == "" {
		config.ApplicationName = "Application"
	}
	if config.AccentColor == "" {
		config.AccentColor = "#355c45"
	}
	page := template.Must(template.New("auth").Funcs(template.FuncMap{"tr": translateUI}).Parse(authPage))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth" && r.URL.Path != "/auth/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		lang := authUILanguage(r.Header.Get("Accept-Language"))
		w.Header().Set("Content-Language", lang)
		w.Header().Add("Vary", "Accept-Language")
		data := struct {
			UIConfig
			Lang         string
			Translations map[string]string
		}{UIConfig: config, Lang: lang}
		if lang == "de" {
			data.Translations = authUIGerman
		}
		_ = page.Execute(w, data)
	})
}

const authPage = `<!doctype html>
<html lang="{{.Lang}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{tr .Translations "Sign in"}} · {{.ApplicationName}}</title><style>
:root{font:16px system-ui;color:#242822;background:#f6f5f0;--accent:{{.AccentColor}}}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1rem}.card{width:min(100%,34rem);background:white;border-radius:1rem;padding:2rem;box-shadow:0 1rem 3rem #17220f18}h1{font-size:1.7rem;margin:0 0 .4rem}p{color:#596157;line-height:1.5}label{display:block;margin:1rem 0 .35rem}input,select,button{font:inherit;padding:.7rem;border:1px solid #c9cec6;border-radius:.5rem}input{width:100%}button{background:var(--accent);border-color:var(--accent);color:white;cursor:pointer;margin:.5rem .35rem .2rem 0}button.secondary{background:white;color:var(--accent)}.hidden{display:none!important}.row{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap}.row input{flex:1;min-width:10rem}#message{min-height:1.5rem;color:#a33425}.user{padding:.7rem 0;border-top:1px solid #e5e8e2}.small{font-size:.9rem}{{.CSS}}</style></head>
<body><main class="card"><h1>{{.ApplicationName}}</h1><p id="intro">{{tr .Translations "Sign in to continue."}}</p><p id="message" role="status" aria-live="polite"></p>
<section id="setup" class="hidden"><label for="name">{{tr .Translations "Your name"}}</label><input id="name" autocomplete="name"><label for="code">{{tr .Translations "Setup code"}}</label><input id="code" autocomplete="one-time-code"><button id="register">{{tr .Translations "Create account and passkey"}}</button><button id="openIDConnect" class="hidden">{{tr .Translations "Continue with OpenID Connect"}}</button></section>
<section id="login" class="hidden"><button id="loginPasskey">{{tr .Translations "Sign in with passkey"}}</button><button id="loginOpenIDConnect" class="hidden">{{tr .Translations "Sign in with OpenID Connect"}}</button><div id="inviteControls"><p class="small">{{tr .Translations "Have an invitation? Enter it to create your account."}}</p><label for="invite">{{tr .Translations "Invitation code"}}</label><input id="invite" autocomplete="one-time-code"><button id="acceptInvite" class="secondary">{{tr .Translations "Register with passkey"}}</button><button id="acceptOpenIDConnect" class="secondary hidden">{{tr .Translations "Register with OpenID Connect"}}</button></div></section>
<section id="account" class="hidden"><p id="welcome"></p><button id="addPasskey" class="secondary hidden">{{tr .Translations "Add another passkey"}}</button><div id="admin" class="hidden"><h2 id="adminTitle">{{tr .Translations "Users and invitations"}}</h2><div id="adminInviteControls"><label for="inviteName">{{tr .Translations "Invitee name"}}</label><div class="row"><input id="inviteName"><button id="makeInvite">{{tr .Translations "Create invitation"}}</button></div><p id="inviteResult" class="small"></p></div><div id="users"></div></div><button id="logout" class="secondary">{{tr .Translations "Sign out"}}</button></section>
{{if .HelpURL}}<p class="small"><a href="{{.HelpURL}}">{{tr .Translations "Help"}}</a></p>{{end}}
</main><script>
const translations={{.Translations}};
const tr=text=>translations&&Object.hasOwn(translations,text)?translations[text]:text;
const $=s=>document.querySelector(s), msg=(s='')=>$('#message').textContent=s;
function showError(error){
  if(error instanceof DOMException || error instanceof TypeError){msg(tr('Request failed'));return}
  msg(error.message);
}
async function clearOfflineState(){if(navigator.serviceWorker?.controller){const channel=new MessageChannel();await new Promise(resolve=>{const timeout=setTimeout(resolve,1000);channel.port1.onmessage=()=>{clearTimeout(timeout);resolve()};navigator.serviceWorker.controller.postMessage({type:'clear'},[channel.port2])})}if('serviceWorker'in navigator){const regs=await navigator.serviceWorker.getRegistrations();await Promise.all(regs.map(r=>r.unregister()))}if('caches'in window)await Promise.all((await caches.keys()).map(k=>caches.delete(k)))}
async function api(path,body,method){const r=await fetch(path,{method:method||(body?'POST':'GET'),headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined,credentials:'same-origin'});const v=await r.json().catch(()=>({}));if(!r.ok)throw Error(tr(v.error||'Request failed'));return v}
const decode=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));const encode=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
function credentialOptions({publicKey}){
  publicKey.challenge=decode(publicKey.challenge);
  if(publicKey.user)publicKey.user.id=decode(publicKey.user.id);
  for(const credential of publicKey.excludeCredentials||[])credential.id=decode(credential.id);
  for(const credential of publicKey.allowCredentials||[])credential.id=decode(credential.id);
  return publicKey;
}
function credentialJSON(c){const response={clientDataJSON:encode(c.response.clientDataJSON)};if(c.response.attestationObject)response.attestationObject=encode(c.response.attestationObject);if(c.response.authenticatorData)response.authenticatorData=encode(c.response.authenticatorData);if(c.response.signature)response.signature=encode(c.response.signature);if(c.response.userHandle)response.userHandle=encode(c.response.userHandle);return {id:c.id,rawId:encode(c.rawId),type:c.type,response,clientExtensionResults:c.getClientExtensionResults()}}
async function ceremony(begin,finish,body){const start=await api(begin,body);const credential=await navigator.credentials.create({publicKey:credentialOptions(start.options)});return api(finish,{ceremonyId:start.ceremonyId,response:credentialJSON(credential)})}
async function login(){const start=await api('/auth/login/begin',{});const c=await navigator.credentials.get({publicKey:credentialOptions(start.options)});await api('/auth/login/finish',{ceremonyId:start.ceremonyId,response:credentialJSON(c)});location.href='/'}
function openIDConnect(start,body){return api(start,body).then(v=>location.assign(v.url))}
async function refresh(){const s=await api('/auth/status');if(s.mode==='none'){location.replace('/');return}$('#setup').classList.toggle('hidden',!s.firstUser);$('#login').classList.toggle('hidden',s.firstUser||s.authenticated);$('#account').classList.toggle('hidden',!s.authenticated);$('#openIDConnect').classList.toggle('hidden',s.mode!=='openidconnect');$('#loginOpenIDConnect').classList.toggle('hidden',s.mode!=='openidconnect');$('#acceptOpenIDConnect').classList.toggle('hidden',s.mode!=='openidconnect');$('#register').classList.toggle('hidden',s.mode==='openidconnect');$('#loginPasskey').classList.toggle('hidden',s.mode==='openidconnect');$('#acceptInvite').classList.toggle('hidden',s.mode==='openidconnect');$('#addPasskey').classList.toggle('hidden',s.mode!=='passkey'||!s.authenticated);$('#inviteControls').classList.toggle('hidden',!!s.invitationsDisabled);$('#adminInviteControls').classList.toggle('hidden',!!s.invitationsDisabled);$('#adminTitle').textContent=tr(s.invitationsDisabled?'Users':'Users and invitations');if(s.authenticated){const u=await api('/auth/me');$('#welcome').textContent=tr('Signed in as {name} ({role})').replace(/\{(name|role)\}/g,(_,key)=>key==='name'?u.name:tr(u.role));if(u.role==='admin'){ $('#admin').classList.remove('hidden');loadUsers() }}}
async function loadUsers(){try{const users=await api('/auth/users');$('#users').replaceChildren(...users.map(u=>{const d=document.createElement('div');d.className='user row';const label=document.createElement('span');label.textContent=u.name;const select=document.createElement('select');for(const role of ['member','admin']){const option=document.createElement('option');option.value=role;option.textContent=tr(role);option.selected=u.role===role;select.append(option)}select.onchange=()=>api('/auth/users/'+encodeURIComponent(u.id)+'/role',{role:select.value},'PUT').catch(e=>{showError(e);loadUsers()});const del=document.createElement('button');del.className='secondary';del.textContent=tr('Remove');del.onclick=()=>api('/auth/users/'+encodeURIComponent(u.id),null,'DELETE').then(loadUsers).catch(e=>showError(e));d.append(label,select,del);return d}))}catch(e){showError(e)}}
$('#register').onclick=async()=>{try{msg('');await ceremony('/auth/bootstrap/begin','/auth/bootstrap/finish',{name:$('#name').value.trim(),code:$('#code').value});location.href='/'}catch(e){showError(e)}};
$('#openIDConnect').onclick=()=>openIDConnect('/auth/openidconnect/start',{name:$('#name').value.trim(),code:$('#code').value}).catch(e=>showError(e));
$('#loginPasskey').onclick=()=>login().catch(e=>showError(e));$('#loginOpenIDConnect').onclick=()=>openIDConnect('/auth/openidconnect/start',{}).catch(e=>showError(e));
$('#acceptInvite').onclick=async()=>{try{msg('');const start=await api('/auth/invitations/register/begin',{code:$('#invite').value});const c=await navigator.credentials.create({publicKey:credentialOptions(start.options)});await api('/auth/invitations/register/finish',{ceremonyId:start.ceremonyId,response:credentialJSON(c)});location.href='/'}catch(e){showError(e)}};
$('#acceptOpenIDConnect').onclick=()=>openIDConnect('/auth/openidconnect/start',{code:$('#invite').value}).catch(e=>showError(e));
$('#makeInvite').onclick=async()=>{try{const v=await api('/auth/invitations',{name:$('#inviteName').value.trim()});const url=new URL('/auth',location.origin);url.searchParams.set('invite',v.code);$('#inviteResult').textContent=tr('Invitation link (copy and share): ')+url.href}catch(e){showError(e)}};
$('#addPasskey').onclick=async()=>{try{await ceremony('/auth/passkeys/begin','/auth/passkeys/finish',{});msg(tr('Passkey added'))}catch(e){showError(e)}};
$('#logout').onclick=async()=>{try{await api('/auth/logout',{});location.href='/auth'}catch(e){showError(e)}};
const params=new URLSearchParams(location.search);
const callbackMessages={
  group:'Your identity provider account is missing the required group membership.',
  cancelled:'Sign-in was cancelled or denied by the identity provider.',
  invitation:'An invitation is required to create an account.'
};
const callbackError=params.get('error');
if(callbackError)msg(tr(Object.hasOwn(callbackMessages,callbackError)?callbackMessages[callbackError]:'Sign-in could not be completed. Please try again.'));
const invite=params.get('invite');if(invite){$('#invite').value=invite;$('#code').value=invite}clearOfflineState().then(refresh).catch(e=>showError(e));
</script></body></html>`
