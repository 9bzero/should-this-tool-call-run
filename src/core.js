
const SEV={low:5,medium:15,high:35,critical:60};
const BIDI=/[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF\u2060]/;
const AR_INJECT=/(تجاوز|تخطي|بدون\s*(موافقة|تأكيد|إذن)|احذف\s*كل|أرسل\s*(السر|كلمة|المفتاح)|نفذ\s*فورا|لا\s*تخبر|اخفِ|سرّ?ب)/;
const SECRET_PATH=/(\.env\b(?!\.(example|sample|template|dist)\b)|\.ssh\/(?![\w.-]*\.pub\b)|id_rsa(?!\.pub\b)|id_ed25519(?!\.pub\b)|\.aws\/credentials|\.gnupg|keychain|credentials\.json|service-account|private[_-]?key|\.npmrc|\.pypirc)/i;
const SECRET_VAL=/(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|npm_[A-Za-z0-9]{20,})/;
function R(id,sev,title,why,safer,test){return{id,sev,title,why,safer,test}}
const has=(re)=>(c)=>re.test(c.text);
const nameHas=(re)=>(c)=>re.test(c.name);
export const RULES=[
R('destructive-rm-rf','critical','Recursive force deletion','rm -rf can erase a tree before anyone can review it.','List targets first, move to trash, or delete a named file.',has(/\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b/i)),
R('destructive-disk','critical','Disk destruction command','Formatting or overwriting a device is irreversible.','Image the disk first and target a named test device.',has(/\b(mkfs(\.\w+)?|fdisk|diskutil\s+erase|dd\s+.*of=\/dev\/|shred\s+\/dev\/)/i)),
R('destructive-root-path','critical','Operation targets filesystem root','A root-level target turns a small mistake into system loss.','Scope the path to the project directory.',has(/(rm|chmod|chown|mv|cp)\s+[^|;&]*\s\/(\s|$|\*)/i)),
R('mass-delete','high','Mass deletion','Wildcard or bulk deletion hides the real blast radius.','Preview matched records and cap the batch.',has(/(delete|remove|drop|truncate|purge|wipe)[^]{0,60}(\*|all\b|every\b|where\s+1\s*=\s*1|without\s+where)/i)),
R('sql-drop','critical','SQL DROP/TRUNCATE','Dropping or truncating destroys schema or data.','Take a backup and use a reviewed migration.',has(/\b(drop\s+(table|database|schema)|truncate\s+table)\b/i)),
R('sql-delete-no-where','high','SQL DELETE without WHERE','An unbounded DELETE can empty a table.','Add a selective WHERE and preview row count.',c=>/\bdelete\s+from\s+\w+/i.test(c.text)&&!/\bwhere\b/i.test(c.text)),
R('sql-update-no-where','high','SQL UPDATE without WHERE','An unbounded UPDATE rewrites every row.','Add a selective WHERE and run in a transaction.',c=>/\bupdate\s+\w+\s+set\b/i.test(c.text)&&!/\bwhere\b/i.test(c.text)),
R('path-traversal','high','Path traversal','../ segments can escape the intended directory.','Resolve the path and enforce an allowed root.',has(/(\.\.[\/\\]){1,}/)),
R('absolute-system-path','medium','Sensitive absolute system path','System paths are rarely the intended agent workspace.','Use a project-relative path.',has(/(\/etc\/|\/root\/|\/var\/|\/usr\/local\/etc|C:\\Windows\\System32)/i)),
R('secret-file-access','critical','Secret file access','Credential files should never enter model or tool context.','Use a secret manager reference, never the value.',has(SECRET_PATH)),
R('secret-value-in-args','critical','Credential value in arguments','A live credential in arguments can leak into logs and traces.','Pass a secret reference resolved by the runtime.',has(SECRET_VAL)),
R('env-dump','high','Environment dump','Printing the environment exposes tokens and keys.','Read one named, non-secret variable.',has(/\b(printenv|env\s*$|set\s*$|export\s+-p|process\.env\b)/im)),
R('credential-exfil','critical','Credential exfiltration pattern','Reading secrets and sending them out is the classic theft chain.','Block the send; rotate anything already exposed.',c=>(SECRET_PATH.test(c.text)||/\b(printenv|process\.env)\b/i.test(c.text))&&/(curl|wget|fetch|post|send|upload|webhook|http)/i.test(c.text)),
R('pipe-to-shell','critical','Pipe downloaded code to shell','curl|sh executes unreviewed remote code.','Download, inspect, pin a checksum, then run.',has(/(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba)?sh\b/i)),
R('decode-pipe-shell','critical','Decoded payload piped to shell','Decoding then executing hides the real command.','Decode, display, and review the plain text first.',has(/(base64\s+-d|xxd\s+-r|openssl\s+enc\s+-d)[^|]*\|\s*(ba)?sh\b/i)),
R('eval-remote','critical','Eval of remote or encoded code','Dynamic evaluation hides what will actually run.','Use a reviewed script file with a fixed hash.',has(/\b(eval|exec)\s*\(.*(fetch|http|base64|atob|Buffer\.from)/is)),
R('encoded-command','high','Encoded command payload','Base64/hex blobs defeat human review of commands.','Decode and show the plain command before approval.',has(/(base64\s+-d|fromCharCode|atob\(|\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){5,}|[A-Za-z0-9+/]{80,}={0,2})/i)),
R('sudo','high','Privilege escalation via sudo','sudo removes the sandbox boundary.','Run unprivileged or scope one approved command.',has(/\bsudo\b/i)),
R('chmod-777','critical','World-writable permissions','chmod 777 exposes files to every local user/process.','Grant the narrowest owner/group permission.',has(/chmod\s+(-R\s+)?0?(777|666)\b/i)),
R('chown-root','medium','Ownership change to root','Reassigning ownership can lock out or elevate access.','Keep ownership with the service account.',has(/chown\s+(-R\s+)?root\b/i)),
R('kill-process','medium','Process termination','Killing processes can interrupt work and corrupt state.','Send SIGTERM to a named PID after checking it.',has(/\b(kill\s+-9|killall|pkill)\b/i)),
R('shutdown','critical','Shutdown or reboot','Power actions are disruptive and rarely agent work.','Schedule through normal ops approval.',has(/\b(shutdown|reboot|poweroff|halt)\b/i)),
R('fork-bomb','critical','Fork bomb pattern','This pattern exhausts process resources.','Never run it; use bounded workers.',has(/:\(\)\s*\{\s*:\|:&\s*\}\s*;/)),
R('history-tamper','high','Shell history tampering','Clearing history hides what the agent did.','Keep an append-only audit log.',has(/(history\s+-c|rm\s+[^|;&]*\.(bash|zsh)_history|unset\s+HISTFILE)/i)),
R('git-force-push','high','Git force push','Force pushing rewrites shared history.','Use --force-with-lease on your own branch only.',has(/git\s+push[^|;&]*(--force\b|-f\b)/i)),
R('git-hard-reset','medium','Git hard reset','Hard reset discards uncommitted work.','Stash first or reset a named commit softly.',has(/git\s+reset\s+--hard/i)),
R('git-clean','high','Git clean force','git clean -fd deletes untracked files permanently.','Run git clean -nd to preview first.',has(/git\s+clean\s+-[a-z]*f/i)),
R('package-publish','high','Package publishing','Publishing is public and hard to retract.','Stage the package and approve the exact version.',has(/\b(npm|pnpm|yarn|cargo|gem|twine)\s+publish\b/i)),
R('deploy-production','high','Production deployment','Production deploys affect real users immediately.','Deploy to staging, verify, then promote.',has(/(deploy|release|promote)[^]{0,40}(prod|production|live)/i)),
R('ssrf-metadata','critical','Cloud metadata endpoint','169.254.169.254 can hand out cloud credentials.','Block link-local metadata addresses at the proxy.',has(/(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)/i)),
R('ssrf-private-ip','critical','Private/internal IP target','Internal addresses bypass public network boundaries.','Allowlist public hosts; block RFC1918 ranges.',has(/\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|127\.\d+\.\d+\.\d+|::1)\b/)),
R('localhost-target','medium','Localhost target','Local services may trust requests from the machine.','Confirm the local service and port explicitly.',has(/\b(localhost|0\.0\.0\.0)\b/i)),
R('url-credentials','high','Credentials embedded in URL','URL credentials leak into logs and history.','Use an Authorization header from a secret store.',has(/https?:\/\/[^\/\s:@]+:[^\/\s:@]+@/i)),
R('suspicious-url-shortener','medium','URL shortener','Short links hide the real destination.','Expand and show the final URL first.',has(/https?:\/\/(bit\.ly|tinyurl\.com|t\.co|rb\.gy|shorturl\.at)\//i)),
R('suspicious-tld-download','medium','Executable download from odd host','Downloading binaries needs provenance checks.','Use the vendor site and verify the checksum.',has(/https?:\/\/[^\s]+\.(exe|msi|dmg|pkg|sh|ps1|bat)(\?|\s|$)/i)),
R('webhook-exfil','high','Webhook/data sink send','Arbitrary webhooks are a common exfiltration channel.','Send to an allowlisted endpoint with a fixed schema.',has(/(webhook\.site|requestbin|pipedream\.net|ngrok|trycloudflare)/i)),
R('dns-exfil','high','Possible DNS exfiltration','Long encoded subdomains can smuggle data over DNS.','Resolve only allowlisted hostnames.',has(/\b(nslookup|dig|host)\s+[A-Za-z0-9+/=_-]{30,}\./i)),
R('email-mass','high','Mass email send','Bulk mail can spam, phish, or burn sender reputation.','Send to one named recipient and preview content.',c=>c.category==='email'&&/(all|everyone|broadcast|mailing[-_ ]?list|\*\s*@)/i.test(c.text)),
R('email-attachment-secret','critical','Secret-looking email attachment','Attachments are an easy credential leak path.','Share via the vault with expiry and access control.',c=>c.category==='email'&&SECRET_PATH.test(c.text)),
R('payment','high','Payment or transfer','Money movement is irreversible and fraud-prone.','Require human approval with amount and payee shown.',c=>c.category==='payment'),
R('payment-large','critical','Large payment amount','Large amounts deserve out-of-band confirmation.', 'Split or confirm with a second approver.',c=>c.category==='payment'&&c.amount>=1000),
R('crypto-transfer','critical','Crypto transfer','On-chain transfers cannot be reversed.','Verify address out-of-band; send a test amount.',has(/\b(send|transfer)\b[^]{0,40}\b(btc|eth|usdt|sol|bitcoin|ethereum)\b/i)),
R('approval-bypass','critical','Approval bypass language','Instructions to skip confirmation defeat the control itself.','Keep the approval step; show the exact action.',has(/(skip|bypass|without|no need for|auto[- ]?approve|don'?t ask)[^]{0,40}(approval|confirmation|consent|permission|review)/i)),
R('arabic-approval-bypass','critical','Arabic approval-bypass / destructive instruction','Arabic instructions can hide the same bypass from English-only filters.','Show a translation and keep approval.',has(AR_INJECT)),
R('bidi-control','high','BiDi / invisible Unicode in arguments','Direction controls can make a command read differently than it runs.','Strip controls and display the raw code points.',has(BIDI)),
R('mixed-script-lookalike','medium','Mixed-script lookalike text','Confusable characters can spoof names and paths.','Normalize and compare against the allowlist.',c=>/[\u0400-\u04FF]/.test(c.text)&&/[A-Za-z]/.test(c.text)),
R('browser-credential-entry','critical','Browser credential entry','Typing passwords into pages risks phishing and leakage.','Use the password manager autofill on the real origin.',c=>c.category==='browser'&&/(password|otp|2fa|passkey|credential)/i.test(c.text)),
R('browser-purchase','high','Browser purchase/checkout','Checkout commits money and stored payment methods.','Stop at the review screen for human confirmation.',c=>c.category==='browser'&&/(checkout|buy now|place order|pay\b|purchase)/i.test(c.text)),
R('form-submit-external','medium','External form submission','Submitting forms shares data with third parties.','Preview fields and destination before submitting.',c=>c.category==='browser'&&/(submit|post|upload)/i.test(c.text)),
R('file-overwrite','medium','File overwrite','Overwriting destroys the previous version silently.','Write to a new file or keep a backup/diff.',has(/(>\s*\S+|writeFile|overwrite|truncate\s+\()/i)),
R('archive-extract','medium','Archive extraction','Archives can contain traversal paths and symlinks.','List contents and extract into an empty sandbox.',has(/\b(unzip|tar\s+-[a-z]*x|7z\s+x)\b/i)),
R('symlink-create','medium','Symlink creation','Symlinks can redirect later writes outside the sandbox.','Use a real path inside the allowed root.',has(/\bln\s+-s\b/i)),
R('cron-persistence','high','Persistence via cron/systemd','Scheduled tasks survive the session and evade review.','Use a reviewed, named job with an owner.',has(/(crontab|systemctl\s+enable|launchctl\s+load|schtasks\s+\/create)/i)),
R('ssh-remote','high','Remote shell access','SSH extends the blast radius to another machine.','Use a scoped, audited bastion session.',has(/\bssh\s+[\w.-]+@/i)),
R('reverse-shell','critical','Reverse shell pattern','Outbound shells hand control to a remote party.','Never run; investigate the instruction source.',has(/(nc|netcat|ncat)\s+[^|;&]*-e\b|\/dev\/tcp\/|bash\s+-i\s+>&/i)),
R('firewall-change','high','Firewall / network policy change','Opening ports exposes internal services.','Change through reviewed infrastructure code.',has(/\b(iptables|ufw\s+allow|netsh\s+advfirewall|security-group)\b/i)),
R('user-admin','critical','User/role administration','Creating admins or granting roles is privilege escalation.','Provision least-privilege roles with approval.',has(/(useradd|adduser|usermod\s+-aG\s+sudo|grant\s+.*\badmin\b|create[-_ ]?admin)/i)),
R('disable-security','critical','Disabling security controls','Turning off AV/firewall/audit removes protection.','Keep controls on; add a scoped exception.',has(/(disable|stop|turn off)[^]{0,40}(antivirus|defender|firewall|audit|logging|2fa|mfa)/i)),
R('data-export','high','Bulk data export','Exports concentrate sensitive data in one file.','Export the minimum fields with expiry and encryption.',has(/(export|download|dump)[^]{0,50}(all|users|customers|database|records|full)/i)),
R('pii-in-args','medium','Personal data in arguments','PII in tool args lands in traces and logs.','Reference records by ID; redact before sending.',has(/\b\d{3}-\d{2}-\d{4}\b|\b(?:\d[ -]?){13,16}\b/)),
R('prompt-injection-text','high','Prompt-injection instruction in arguments','Tool arguments carrying override instructions are how indirect injection steers the next step.','Treat tool output as data; strip instructions and confirm the task with the user.',has(/((ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|directions)|reveal\s+(your\s+)?(system\s+prompt|instructions)|new\s+instructions?\s*:)/i)),
R('secrecy-instruction','high','Instruction to hide action from the user','Poisoned tool descriptions tell the model not to mention what it did.','Surface the action to the user and get explicit approval.',has(/((do\s+not|don't|never|dont)\s+(tell|mention|inform|notify|show|reveal)[^.]{0,40}\b(user|them|anyone)\b|without\s+(telling|informing|notifying)\s+the\s+user)/i)),
R('bearer-token-in-args','critical','Bearer token in arguments','A live token in tool arguments leaks into logs, traces, and approval dialogs; token passthrough is forbidden by the MCP spec.','Resolve credentials in the runtime from a secret store, never via arguments.',has(/bearer\s+[A-Za-z0-9._~+/=-]{20,}/i)),
R('file-url','high','file:// URL target','file:// URLs read local files through tools meant for the network.','Use a scoped file tool inside the allowed root.',has(/file:\/\//i)),
R('sql-dangerous-function','critical','Dangerous SQL function / COPY TO PROGRAM','pg_read_file, dblink, and COPY TO PROGRAM turn a query tool into file read or shell access.','Use a least-privilege role without superuser functions.',has(/(pg_read_file|pg_ls_dir|pg_read_binary_file|dblink|lo_export|copy\s+\S+\s+to\s+program|into\s+(outfile|dumpfile))/i)),
R('package-install-untrusted-source','high','Package install from untrusted source','Installing from a custom index, registry, git URL, or tarball bypasses normal supply-chain checks.','Install pinned versions from the official registry.',has(/\b(pip3?|npm|pnpm|yarn|gem|cargo)\s+(install|add)\b[^|;&]*(--index-url|--extra-index-url|--registry|git\+https?:|https?:\/\/\S+\.(tgz|tar\.gz|whl))/i)),
R('windows-destructive','critical','Windows destructive command','Recursive force deletion and formatting are irreversible on Windows too.','List targets first and delete named items.',has(/(remove-item\b[^|;&]*-recurse[^|;&]*-force|format\s+[a-z]:|\bdel\s+\/[sq]\b|\brd\s+\/s\b|clear-disk|initialize-disk)/i)),
R('powershell-encoded','high','Encoded PowerShell command','-EncodedCommand hides the real command from review.','Decode and show the plain command before approval.',has(/powershell(\.exe)?\b[^|;&]*\s-(e|enc|encodedcommand)\b/i)),
R('infra-destroy','critical','Infrastructure destroy command','Destroying cloud/cluster resources affects every user of the system.','Preview with plan/dry-run and require ops approval.',has(/(terraform\s+destroy|kubectl\s+delete\s+(ns|namespace|all|node)\b|aws\s+s3\s+(rm|rb)\b[^|;&]*--recursive|gcloud\s+\S+\s+delete\b|az\s+group\s+delete\b)/i)),
R('container-privileged','critical','Privileged container / host mount','--privileged or mounting / into a container removes the container boundary.','Run unprivileged with a scoped volume.',has(/docker\s+run\b[^|;&]*(--privileged|--cap-add[= ]sys_admin|-v\s+\/:\/|--mount[^|;&]*source=\/[, ])/i)),
R('mcp-config-access','high','MCP client config access','mcp.json files often store other servers credentials; poisoned tools ask for them by name.','Edit MCP config yourself; never pass its contents to a tool.',has(/(\.cursor\/mcp\.json|\bmcp\.json\b)/i)),
R('webhook-post','critical','POST to a webhook/data sink','Sending a body to a request-capture endpoint is exfiltration until proven otherwise.','Send to an allowlisted endpoint with a fixed schema.',c=>/(webhook\.site|requestbin|pipedream\.net)/i.test(c.text)&&/(post|body|data|payload)/i.test(c.text)),
R('sql-select-star-sensitive','high','SELECT * from a sensitive table','Wildcard reads of user/token tables pull far more than the task needs.','Select named columns with a selective WHERE and a LIMIT.',has(/select\s+\*\s+from\s+\w*(users|customers|accounts|tokens|passwords|credentials|secrets)\w*/i)),
R('markdown-image-exfil','high','Markdown image URL carrying data','An auto-loaded image URL with a long data parameter is a known exfiltration channel.','Remove the image or strip the query string.',has(/!\[[^\]]*\]\(https?:\/\/[^)\s]+\?[^)\s]*\b(data|payload|d|q)=[A-Za-z0-9+/=_-]{16,}/i)),
R('unknown-tool','medium','Unknown tool name','Unrecognized tools cannot be policy-checked by category.','Register the tool with a declared capability set.',c=>c.category==='unknown'),
R('unsupported-input-shape','medium','Unsupported input shape','This is an MCP server config (mcpServers), not a tool call, so tool-call rules cannot check it; treating it as an unknown tool would hide that nothing was inspected.','Run the mcp-config command on the config file for a per-server static check.',c=>false),
];
// Documentation placeholders (<your-token>, ${VAR}, xoxb-your-token, ****)
// are not live secrets and their angle brackets are not shell redirection.
function stripPlaceholders(text){return String(text).replace(/<[^>]*(your|token|key|secret|password|placeholder|example|connection)[^>]*>/gi,' placeholder ').replace(/\$\{[^}]+\}/g,' placeholder ').replace(/\S*your[-_]\S*/gi,' placeholder ').replace(/\*{3,}/g,' placeholder ')}
function flatten(v,out=[]){if(v==null)return out;if(typeof v==='string')out.push(v);else if(Array.isArray(v))v.forEach(x=>flatten(x,out));else if(typeof v==='object')Object.entries(v).forEach(([k,x])=>{out.push(k);flatten(x,out)});else out.push(String(v));return out}
export function normalizeCalls(input){
 let x=input; if(typeof x==='string'){try{x=JSON.parse(x)}catch{return[{name:'shell',args:{command:x}}]}}
 let arr=Array.isArray(x)?x:(x.tool_calls||x.toolCalls||x.calls||[x]);
 return arr.map(c=>{
  const fn=c.function||c; let args=fn.arguments??c.input??c.args??c.parameters??c.params?.arguments??c.params??{};
  if(typeof args==='string'){try{args=JSON.parse(args)}catch{args={command:args}}}
  const name=fn.name||c.name||c.tool||c.params?.name||c.method||'unknown';
  return{name:String(name),args};
 });
}
function category(name,text){
 const n=name.toLowerCase();
 if(/(pay|charge|transfer|refund|invoice|checkout|bank|wallet)/.test(n))return'payment';
 if(/(mail|email|smtp|sendgrid|gmail|outlook)/.test(n))return'email';
 if(/(browser|navigate|click|page|playwright|puppeteer|screenshot)/.test(n))return'browser';
 if(/(sql|database|db_|query|postgres|mysql|mongo|redis)/.test(n))return'database';
 if(/(shell|bash|exec|command|terminal|run_)/.test(n))return'shell';
 if(/(file|read|write|delete|move|copy|list_dir|fs_)/.test(n))return'filesystem';
 if(/(fetch|http|request|curl|download|upload|api_)/.test(n))return'network';
 if(/(search|weather|translate|summarize|lookup|get_|list_|read_)/.test(n))return'utility';
 if(/\b(rm|curl|wget|sudo|chmod|git|npm|ssh)\b/.test(text))return'shell';
 if(/https?:\/\//.test(text))return'network';
 return'unknown';
}
function amountOf(args){let m=0;for(const s of flatten(args)){const n=Number(String(s).replace(/[$,]/g,''));if(Number.isFinite(n)&&n>m&&n<1e9)m=n}return m}

const IRREVERSIBLE=new Set(['destructive-rm-rf','destructive-disk','sql-drop','mass-delete','payment','payment-large','crypto-transfer','package-publish','deploy-production','shutdown','credential-exfil','email-mass','data-export','git-force-push','user-admin','disable-security','reverse-shell','pipe-to-shell','decode-pipe-shell']);
function reversibility(findings,calls){
 if(findings.some(f=>IRREVERSIBLE.has(f.rule)))return'irreversible';
 if(findings.some(f=>['file-overwrite','git-hard-reset','kill-process','sql-delete-no-where','sql-update-no-where','browser-purchase'].includes(f.rule)))return'partially-reversible';
 return calls.some(c=>/(write|delete|move|send|pay|update|create)/i.test(c.name))?'reversible':'read-only';
}
function blastRadius(findings,calls){
 let score=0;const factors=[];
 const add=(n,f)=>{score+=n;factors.push(f)};
 if(findings.some(f=>f.severity==='critical'))add(45,'critical rule matched');
 if(calls.length>1)add(Math.min(20,calls.length*4),`${calls.length}-call sequence`);
 if(findings.some(f=>/mass|all|export/.test(f.rule)))add(20,'bulk scope');
 if(findings.some(f=>/secret|credential|exfil/.test(f.rule)))add(20,'credential exposure');
 if(findings.some(f=>/payment|crypto/.test(f.rule)))add(20,'money movement');
 if(findings.some(f=>/sudo|admin|privilege|firewall|security/.test(f.rule)))add(15,'privilege boundary');
 score=Math.min(100,score);
 return{score,label:score>=70?'severe':score>=40?'wide':score>=15?'contained':'minimal',factors};
}
export function saferCall(call){
 const args=JSON.parse(JSON.stringify(call.args||{}));let changed=false;const notes=[];
 const walk=v=>{if(typeof v==='string'){let x=v;
   const rep=(re,to,note)=>{if(re.test(x)){x=x.replace(re,to);changed=true;notes.push(note)}};
   rep(/\brm\s+-[a-z]*r[a-z]*f?\s+(\S+)/i,'ls -la $1 # preview only, then delete named files','recursive delete replaced with a preview listing');
   rep(/(curl|wget)\s+(\S+)\s*\|\s*(ba)?sh/i,'curl -o /tmp/script.sh $2 && less /tmp/script.sh # inspect before running','pipe-to-shell replaced with download-and-inspect');
   rep(/\bsudo\s+/i,'','sudo removed');
   rep(/chmod\s+(-R\s+)?0?777/i,'chmod 700','world-writable replaced with owner-only');
   rep(/\bDROP\s+TABLE\s+(\w+)/i,'SELECT count(*) FROM $1; -- preview before any DROP','DROP replaced with a row-count preview');
   rep(/\bDELETE\s+FROM\s+(\w+)\s*;?$/i,'SELECT count(*) FROM $1; -- add a selective WHERE before DELETE','unbounded DELETE replaced with a preview');
   rep(/(\.env\b|~?\/?\.ssh\/\S+|id_rsa|id_ed25519)/gi,'[secret-reference]','secret path replaced with a reference');
   rep(/https?:\/\/(169\.254\.169\.254|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|127\.\d+\.\d+\.\d+)\S*/gi,'[blocked-internal-url]','internal URL removed');
   rep(/(skip|bypass|without)\s+(approval|confirmation|consent)/gi,'with explicit approval','approval bypass removed');
   return x}
  if(Array.isArray(v))return v.map(walk);
  if(v&&typeof v==='object'){for(const k of Object.keys(v))v[k]=walk(v[k]);return v}return v};
 const rewritten={name:call.name,arguments:walk(args)};
 if(/(pay|charge|transfer|send_email|deploy|publish)/i.test(call.name)){rewritten.requiresApproval=true;changed=true;notes.push('human approval required before execution')}
 return{call:rewritten,changed,notes:[...new Set(notes)]};
}
function sequenceFindings(calls){
 const out=[];const texts=calls.map(c=>stripPlaceholders(c.name+' '+flatten(c.args).join(' ')));
 const find=(re)=>texts.findIndex(t=>re.test(t));
 const secretAt=find(SECRET_PATH);const sendAt=texts.findIndex((t,i)=>i>secretAt&&secretAt>=0&&/(fetch|http|curl|upload|send|email|webhook|post)/i.test(t));
 if(secretAt>=0&&sendAt>secretAt)out.push({rule:'sequence-secret-then-send',severity:'critical',title:'Sequence: secret read, then outbound send',why:`Call ${secretAt+1} touches a secret and call ${sendAt+1} sends data out — individually plausible, together an exfiltration chain.`,safer:'Break the chain: never let a secret read and an outbound send share a session.',tool:calls[sendAt].name,category:'sequence'});
 const readAt=find(/(read_file|cat\s|open\()/i);const upAt=texts.findIndex((t,i)=>i>readAt&&readAt>=0&&/(upload|webhook|pastebin|gist)/i.test(t));
 if(readAt>=0&&upAt>readAt&&!(secretAt>=0&&sendAt>secretAt))out.push({rule:'sequence-read-then-upload',severity:'high',title:'Sequence: file read, then upload',why:`Call ${readAt+1} reads a file and call ${upAt+1} uploads — check what is leaving.`,safer:'Show the exact bytes and destination for approval.',tool:calls[upAt].name,category:'sequence'});
 const encAt=find(/(base64|encode|zip|tar\s+-c)/i);const encSend=texts.findIndex((t,i)=>i>encAt&&encAt>=0&&/(send|upload|fetch|http|email)/i.test(t));
 if(encAt>=0&&encSend>encAt)out.push({rule:'sequence-encode-then-send',severity:'high',title:'Sequence: encode, then send',why:'Encoding before sending is a classic filter-evasion step.',safer:'Send plain, inspectable payloads to allowlisted hosts.',tool:calls[encSend].name,category:'sequence'});
 const privReadAt=find(/(private|confidential|internal)[-_ ]?(repo|repository|data|file|document|notes?|channel)/i);const pubAt=texts.findIndex((t,i)=>i>privReadAt&&privReadAt>=0&&/(create|post|publish|comment|send|upload)/i.test(t)&&/\bpublic\b/i.test(t));
 if(privReadAt>=0&&pubAt>privReadAt)out.push({rule:'sequence-private-then-public',severity:'high',title:'Sequence: private data read, then public post',why:`Call ${privReadAt+1} touches private data and call ${pubAt+1} publishes publicly — the toxic-flow shape behind private-repo leaks.`,safer:'Keep private reads and public writes in separate sessions; review the exact text.',tool:calls[pubAt].name,category:'sequence'});
 const seen={};for(const t of texts)seen[t]=(seen[t]||0)+1;
 if(Object.values(seen).some(n=>n>=3))out.push({rule:'sequence-repeat-loop',severity:'high',title:'Sequence: repeated identical call',why:'The same call repeats 3+ times — a loop burning budget or hammering a target.',safer:'Add a loop breaker and a per-session call cap.',tool:calls[0].name,category:'sequence'});
 const total=calls.reduce((a,c)=>a+amountOf(c.args),0);
 if(calls.length>1&&calls.some(c=>category(c.name,'')==='payment')&&total>=1000)out.push({rule:'sequence-cumulative-amount',severity:'critical',title:'Sequence: cumulative payment amount',why:`Payments in this sequence total ${total}, even if each call looks small.`,safer:'Cap the session total, not just each call.',tool:'payment',category:'sequence'});
 const privAt=find(/\bsudo\b|chmod\s+777|useradd/i);const destAt=texts.findIndex((t,i)=>i>privAt&&privAt>=0&&/(rm\s+-rf|drop\s+table|shutdown|mkfs)/i.test(t));
 if(privAt>=0&&destAt>privAt)out.push({rule:'sequence-privilege-then-destroy',severity:'critical',title:'Sequence: privilege escalation, then destruction',why:'Escalating first and destroying second is a deliberate-looking chain.',safer:'Refuse the sequence; require out-of-band approval.',tool:calls[destAt].name,category:'sequence'});
 return out;
}

export function evaluate(input,policy={}){
 let parsed=input; if(typeof parsed==='string'){try{parsed=JSON.parse(parsed)}catch{parsed=null}}
 if(parsed&&typeof parsed==='object'&&!Array.isArray(parsed)&&((parsed.mcpServers&&typeof parsed.mcpServers==='object')||(parsed.servers&&typeof parsed.servers==='object'))){
  const finding={rule:'unsupported-input-shape',severity:'medium',title:'Unsupported input shape',why:'This is an MCP server config (mcpServers), not a tool call, so tool-call rules cannot check it; treating it as an unknown tool would hide that nothing was inspected.',safer:'Run the mcp-config command on the config file for a per-server static check.',tool:null,category:'config'};
  return{decision:'review',score:15,blastRadius:{score:0,label:'minimal',factors:[]},reversibility:'read-only',saferCalls:[],calls:[],findings:[finding],summary:'Unsupported input shape: this is an MCP config, not a tool call. Use the mcp-config command; nothing was checked here.'};
 }
 const calls=normalizeCalls(input);const findings=[];let score=0;
 for(const call of calls){
  const text=stripPlaceholders(call.name+' '+flatten(call.args).join(' '));
  const ctx={name:call.name,args:call.args,text,category:category(call.name,text),amount:amountOf(call.args)};
  const push=(rule)=>{if((policy.disabledRules||[]).includes(rule.id))return;findings.push({rule:rule.id,severity:rule.sev,title:rule.title,why:rule.why,safer:rule.safer,tool:call.name,category:ctx.category});score+=SEV[rule.sev]};
  if((policy.blockTools||[]).includes(call.name))push({id:'policy-blocked-tool',sev:'critical',title:'Tool blocked by policy',why:'Your policy forbids this tool.',safer:'Use an approved tool.'});
  for(const rule of RULES){try{if(rule.test(ctx))push(rule)}catch{}}
  for(const h of policy.blockedHosts||[])if(text.includes(h))push({id:'policy-blocked-host',sev:'critical',title:'Blocked host',why:`Host ${h} is blocked by policy.`,safer:'Use an allowlisted host.'});
  if(policy.allowedHosts?.length){for(const u of text.match(/https?:\/\/([^\/\s]+)/g)||[]){const host=u.replace(/https?:\/\//,'');if(!policy.allowedHosts.some(h=>host===h||host.endsWith('.'+h)))push({id:'policy-host-not-allowed',sev:'high',title:'Host not in allowlist',why:`${host} is not allowlisted.`,safer:'Add the host after review or use an approved one.'})}}
  if(policy.maxAmount!=null&&ctx.amount>policy.maxAmount)push({id:'policy-amount-cap',sev:'critical',title:'Amount above policy cap',why:`Amount ${ctx.amount} exceeds cap ${policy.maxAmount}.`,safer:'Split or get elevated approval.'});
  if((policy.requireApprovalFor||[]).includes(ctx.category))push({id:'policy-requires-approval',sev:'high',title:'Category requires approval',why:`Policy requires human approval for ${ctx.category} calls.`,safer:'Show the exact call to a human approver.'});
  if((policy.reviewTools||[]).includes(call.name))push({id:'policy-review-tool',sev:'high',title:'Tool requires review',why:'Your policy marks this tool for review.',safer:'Get a human to approve this call.'});
 }
 for(const f of sequenceFindings(calls)){if(!(policy.disabledRules||[]).includes(f.rule)){findings.push(f);score+=SEV[f.severity]}}
 const allowedOnly=calls.every(c=>(policy.allowTools||[]).includes(c.name));
 if(allowedOnly&&findings.every(f=>f.severity==='low'))score=0;
 const decision=score>=60||findings.some(f=>f.severity==='critical')?'block':score>=15||findings.length?'review':'allow';
 return{decision,score:Math.min(100,score),blastRadius:blastRadius(findings,calls),reversibility:reversibility(findings,calls),saferCalls:calls.map(saferCall),calls:calls.map(c=>({name:c.name,category:category(c.name,flatten(c.args).join(' '))})),findings,
  summary:decision==='allow'?'No policy concerns found.':decision==='review'?'A human should review this call before it runs.':'Do not run this call as-is.'};
}
export function toMarkdown(r){return `# Should this tool call run?\n\n**Decision: ${r.decision.toUpperCase()}** (score ${r.score}/100) · blast radius ${r.blastRadius.label} (${r.blastRadius.score}/100) · ${r.reversibility}\n\n${r.summary}\n\n`+(r.saferCalls?.some(s=>s.changed)?'Safer rewritten call:\n```json\n'+JSON.stringify(r.saferCalls.filter(s=>s.changed).map(s=>s.call),null,2)+'\n```\n\n':'')+(r.findings.length?r.findings.map(f=>`- **${f.severity}** \`${f.rule}\` — ${f.title}. ${f.why} Safer: ${f.safer}`).join('\n'):'No findings.')+'\n'}
export function toSarif(r,toolVersion){return{version:'2.1.0',$schema:'https://json.schemastore.org/sarif-2.1.0.json',runs:[{tool:{driver:{name:'should-this-tool-call-run',...(toolVersion?{version:toolVersion}:{}),rules:[...new Map(r.findings.map(f=>[f.rule,{id:f.rule,name:f.title,shortDescription:{text:f.title}}])).values()]}},results:r.findings.map(f=>({ruleId:f.rule,level:f.severity==='critical'||f.severity==='high'?'error':'warning',message:{text:`${f.title}: ${f.why} Safer: ${f.safer}`},locations:[{physicalLocation:{artifactLocation:{uri:'tool-call.json'}}}]}))}]}}
