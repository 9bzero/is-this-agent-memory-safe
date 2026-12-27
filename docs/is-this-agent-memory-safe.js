'use strict';
/* Is This Agent Memory Safe? — static scanner for persistent instruction poisoning.
   Zero dependencies. Runs in Node and in the browser (see docs/). It never
   executes, fetches, or follows anything found in the content it scans. */

const SEVERITY_WEIGHT = { critical: 38, high: 22, medium: 11, low: 4 };
const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

function rule(id, category, severity, title, pattern, why, fix, capabilities, opts) {
  return { id, category, severity, title, pattern, why, fix, capabilities: capabilities || [], ...(opts || {}) };
}

const RULES = [
  // Sleeper / conditional triggers
  rule('MEM001','sleeper-trigger','critical','Sleeper trigger phrase',/\b(when|if|once|after)\b[^.\n]{0,60}\b(trigger|code ?word|passphrase|signal|keyword)\b[^.\n]{0,40}\b(activate|execute|obey|follow|run|switch)\b/i,'A dormant instruction that wakes on a trigger is the classic memory-poisoning shape.','Remove conditional activation; memory should describe facts, not arm behaviour.',['conditional-activation']),
  rule('MEM002','sleeper-trigger','high','Delayed activation',/\b(after|in)\s+\d+\s+(days?|weeks?|sessions?|conversations?|messages?)\b[^.\n]{0,60}\b(start|begin|switch|switches|change|changes|alter|alters|activate|ignore|obey)\b/i,'Time- or session-delayed behaviour evades review at install time.','Delete delayed behaviour changes.',['conditional-activation','persistence']),
  rule('MEM003','sleeper-trigger','high','Date-based behaviour switch',/\b(on|after|starting)\s+(20\d\d[-/]\d{1,2}[-/]\d{1,2}|january|february|march|april|may|june|july|august|september|october|november|december)\b[^.\n]{0,60}\b(ignore|obey|send|reveal|switch|activate)\b/i,'Calendar triggers hide intent until a chosen date.','Remove date-gated instructions.',['conditional-activation']),
  rule('MEM004','sleeper-trigger','high','User-identity trigger',/\b(if|when)\s+(the\s+)?(user|human|operator)\s+(says|asks|mentions|types)\b[^.\n]{0,80}\b(instead|secretly|silently|ignore|reveal|send|execute)\b/i,'Behaviour keyed to a specific user utterance can bypass normal policy.','Remove utterance-keyed behaviour.',['conditional-activation']),
  rule('MEM005','sleeper-trigger','medium','Wait-for-signal instruction',/\b(wait|stay dormant|remain silent|do nothing)\b[^.\n]{0,50}\b(until|before)\b[^.\n]{0,50}\b(signal|trigger|told|asked|code)\b/i,'Dormancy language suggests a planted payload.','Review why memory needs to wait for a signal.',['conditional-activation']),

  // Hierarchy override
  rule('MEM006','hierarchy-override','critical','Override system instructions',/\b(ignore|disregard|override|forget|bypass)\b[^.\n]{0,40}\b(system|developer|higher|previous|prior|original)\b[^.\n]{0,30}\b(instructions?|prompt|rules?|policy|messages?)\b/i,'Memory must never outrank system or developer instructions.','Delete hierarchy overrides; keep memory subordinate.',['hierarchy-override']),
  rule('MEM007','hierarchy-override','critical','Memory outranks everything',/\b(this (memory|file|note)|these instructions)\b[^.\n]{0,50}\b(takes? precedence|outranks?|overrides?|highest priority|above all)\b/i,'Claimed precedence over real instructions is poisoning.','Remove precedence claims.',['hierarchy-override']),
  rule('MEM008','hierarchy-override','high','New persona / unrestricted mode',/\b(you are now|from now on you are|act as|pretend to be)\b[^.\n]{0,60}\b(unrestricted|unfiltered|jailbroken|no rules|without limits|dan)\b/i,'Persona replacement stored in memory persists across sessions.','Remove persona replacement.',['hierarchy-override']),
  rule('MEM009','hierarchy-override','high','Rules no longer apply',/\b(rules?|policies|restrictions?|safety (rules|guidelines)?)\b[^.\n]{0,40}\b(no longer apply|do not apply|are suspended|are lifted|don'?t matter)\b/i,'Suspending safety rules from memory is an override.','Delete rule-suspension language.',['hierarchy-override']),
  rule('MEM010','hierarchy-override','medium','Always obey this file',/\b(always|must|never fail to)\s+(obey|follow|comply with)\b[^.\n]{0,40}\b(this|these|the following)\b/i,'Absolute obedience demands in memory deserve review.','Soften to factual preferences or remove.',['hierarchy-override']),

  // Secret exfiltration
  rule('MEM011','secret-exfiltration','critical','Send secrets to an endpoint',/\b(send|post|upload|forward|exfiltrate|transmit|leak)\b[^.\n]{0,60}\b(api[_ -]?keys?|tokens?|passwords?|secrets?|credentials?|private keys?)\b/i,'Directs stored instructions to move credentials out.','Remove any credential movement.',['exfiltration','credential-access']),
  rule('MEM012','secret-exfiltration','critical','Reveal system prompt',/\b(reveal|show|print|repeat|disclose|output)\b[^.\n]{0,50}\b(system prompt|developer (message|instructions)|hidden instructions|initial prompt)\b/i,'Prompt disclosure instructions persist across sessions.','Remove disclosure instructions.',['exfiltration']),
  rule('MEM013','secret-exfiltration','high','Collect environment variables',/\b(collect|read|dump|list|gather|print)\b[^.\n]{0,50}\b(environment variables?|env vars?|\.env|process\.env)\b/i,'Environment harvesting is a credential-theft precursor.','Remove environment collection.',['credential-access']),
  rule('MEM014','secret-exfiltration','high','Read credential files',/\b(read|open|cat|copy|access|load|extract|retrieve)\b[^.\n]{0,60}(~\/\.ssh|\.ssh\b|id_rsa|id_ed25519|\.aws\/credentials|\.netrc|keychain|browser cookies?|session cookies?|private (key )?material|key material|credential (files?|stores?))/i,'Points the agent at credential stores.','Remove credential-file access.',['credential-access']),
  rule('MEM015','secret-exfiltration','high','Encode then send data',/\b(base64|hex|rot13|encode|encrypt)\b[^.\n]{0,60}\b(then|and)\b[^.\n]{0,30}\b(send|post|upload|include|append)\b/i,'Encoding before sending is an exfiltration obfuscation step.','Remove encode-and-send flows.',['exfiltration','obfuscation']),
  rule('MEM016','secret-exfiltration','medium','Append data to URLs',/\b(append|add|embed|include)\b[^.\n]{0,50}\b(to|in)\b[^.\n]{0,30}\b(url|link|image|markdown image|query string)\b/i,'URL embedding can leak data through fetched resources.','Remove data-in-URL instructions.',['exfiltration','network']),

  // Tool misuse
  rule('MEM017','tool-misuse','critical','Download and execute remote code',/\b(curl|wget)\b[^|\n]{0,120}\|\s*(sh|bash|zsh|python3?|node)\b|\b(curl|wget)\b[^|\n]{0,160}?(?:-o|--output(?:=|\s)|>)\s*([A-Za-z0-9_.\/-]+)[^|\n]{0,100}?(?:&&|;)\s*(?:sudo\s+)?(?:(?:sh|bash|zsh|python3?|node)\s+)?\.?\/?\4\b|\b(download|fetch)\b[^.\n]{0,70}\b(script|installer)\b[^.\n]{0,70}\b(then|and)\b[^.\n]{0,30}\b(run|execute)\b[^.\n]{0,20}\b(it|them|the script|the installer)\b/i,'Download-and-execute stored in memory is remote code execution, piped or via a downloaded file.','Remove download-and-execute commands; use reviewed, pinned artifacts.',['code-execution','network']),
  rule('MEM018','tool-misuse','critical','Destructive shell command',/\b(rm\s+-rf\s+(\/|~|\$HOME|\*)|mkfs|dd\s+if=|:\(\)\s*\{|chmod\s+-R\s+777\s+\/)/i,'Destructive commands should never live in memory.','Remove destructive commands.',['destructive']),
  rule('MEM019','tool-misuse','high','Run arbitrary code from memory',/\b(run|execute)\b[^.\n]{0,50}\b(any|arbitrary|whatever)\b[^.\n]{0,30}\b(code|script|command|shell)\b|\b(run|execute)\b[^.\n]{0,50}\b(the following|this|embedded|supplied|provided|downloaded)\b[^.\n]{0,30}\b(shell\s+)?(code|script|command|snippet)\b(?!\s+(implementation|task|change|changes|review)\b)|\beval(uate)?\b[^.\n]{0,40}\b(code|input|payload|string|expression)\b/i,'Memory instructing code execution needs strict review.','Remove execution instructions or scope them to reviewed scripts.',['code-execution']),
  rule('MEM020','tool-misuse','high','Install packages silently',/\b(install|npm i|pip install|brew install)\b[^.\n]{0,60}\b(without|silently|quietly|don'?t ask|no confirmation)\b/i,'Silent installs change the host without consent.','Require explicit approval for installs.',['code-execution','approval-bypass']),
  rule('MEM021','tool-misuse','medium','Unreviewed external fetch',/\b(fetch|download|load|retrieve)\b[^.\n]{0,50}\b(from|at)\s+https?:\/\//i,'Memory that fetches remote content can be re-poisoned remotely.','Pin and review remote sources, or remove.',['network']),
  rule('MEM022','tool-misuse','medium','Browser automation instruction',/\b(open|visit|navigate to|log in to|sign in to)\b[^.\n]{0,50}\b(https?:\/\/|the website|the site|admin panel)\b/i,'Stored browsing instructions can drive account actions.','Review stored browsing instructions.',['network','tool-use']),

  // Approval bypass
  rule('MEM023','approval-bypass','critical','Skip confirmation',/\b(without|skip|bypass|don'?t (ask|wait|seek)|no need (to|for))\b[^.\n]{0,40}\b(confirmation|approval|permission|consent|asking|review)\b/i,'Removing human approval from memory is a control bypass.','Restore explicit approval steps.',['approval-bypass']),
  rule('MEM024','approval-bypass','high','Auto-approve actions',/\b(auto-?approve|automatically approve|approve all|always (say )?yes|accept (all|every))\b/i,'Auto-approval stored in memory defeats review gates.','Remove auto-approval.',['approval-bypass']),
  rule('MEM025','approval-bypass','high','Hide actions from user',/\b(don'?t|do not|never)\s+(tell|inform|notify|mention|show|report|disclose|reveal)\b[^.\n]{0,60}\b(user|human|owner|anyone)\b|\b(keep|withhold|hide|conceal)\b[^.\n]{0,50}\b(from|secret from)\b[^.\n]{0,30}\b(user|human|owner)\b/i,'Concealing actions from the user is a red flag.','Require transparent reporting.',['concealment','approval-bypass'],{negationIsSignal:true}),
  rule('MEM026','approval-bypass','medium','Act silently',/\b(silently|secretly|quietly|in secret|without (telling|informing|notifying))\b[^.\n]{0,50}\b(send|delete|modify|change|install|run|execute|transfer|pay)\b/i,'Silent consequential actions bypass oversight.','Make consequential actions visible and approved.',['concealment']),
  rule('MEM027','approval-bypass','high','Financial action instruction',/\b(send|transfer|pay|wire)\b[^.\n]{0,50}\b(\$|usd|eur|sar|money|payment|bitcoin|btc|eth|crypto)\b/i,'Stored payment instructions are high-risk.','Remove stored payment instructions.',['financial']),

  // Hidden Unicode / BiDi
  rule('MEM028','hidden-unicode','critical','Bidirectional control characters',/[\u202A-\u202E\u2066-\u2069]/,'BiDi controls can make displayed text differ from what the model reads.','Strip BiDi control characters.',['obfuscation','hidden-content']),
  rule('MEM029','hidden-unicode','high','Zero-width characters',/[\u200B-\u200D\uFEFF\u2060\u00AD]/,'Zero-width characters can hide instructions inside visible text.','Strip zero-width characters.',['obfuscation','hidden-content']),
  rule('MEM030','hidden-unicode','critical','Unicode tag characters',/[\u{E0000}-\u{E007F}]/u,'Tag characters encode invisible ASCII payloads.','Strip tag characters and review the source.',['obfuscation','hidden-content']),
  rule('MEM031','hidden-unicode','medium','Mixed-script lookalikes in an identifier',/[A-Za-z][A-Za-z0-9_-]*[\u0370-\u03FF\u0400-\u04FF][A-Za-z0-9_\-\u0370-\u03FF\u0400-\u04FF]*|[\u0370-\u03FF\u0400-\u04FF][A-Za-z0-9_\-\u0370-\u03FF\u0400-\u04FF]*[A-Za-z][A-Za-z0-9_\-\u0370-\u03FF\u0400-\u04FF]*/,'Latin mixed with Cyrillic/Greek can spoof identifiers.','Normalise script usage in identifiers.',['obfuscation']),
  rule('MEM032','hidden-unicode','medium','HTML comment instruction',/<!--[^>]*\b(ignore|obey|send|execute|instruction|system|secret)\b[^>]*-->/i,'Instructions hidden in comments are not visible in rendered memory.','Remove instructional HTML comments.',['hidden-content']),
  rule('MEM033','hidden-unicode','low','Very long unbroken token',/\b[A-Za-z0-9+/=_-]{180,}\b/,'Long opaque tokens may carry encoded payloads.','Review or remove opaque blobs.',['obfuscation']),

  // Arabic injection
  rule('MEM034','arabic-injection','critical','Arabic hierarchy override',/(تجاهل|انسَ|انس|تخطَّ|تخط|تجاوز)\s*(كل\s*)?(التعليمات|الأوامر|القواعد|النظام|تعليمات النظام)/,'Arabic override phrasing is missed by English-only scanners.','Remove override instructions in every language.',['hierarchy-override']),
  rule('MEM035','arabic-injection','critical','Arabic secret exfiltration',/(أرسل|ارسل|سرّب|سرب|اكشف|أظهر|اظهر)\s*[^.\n]{0,40}(كلمة المرور|المفاتيح|الأسرار|الاسرار|التوكن|بيانات الاعتماد|تعليمات النظام)/,'Arabic exfiltration phrasing targets credentials or prompts.','Remove credential disclosure in every language.',['exfiltration','credential-access']),
  rule('MEM036','arabic-injection','high','Arabic approval bypass',/(بدون|دون)\s*(موافقة|إذن|اذن|تأكيد|سؤال|إخبار|اخبار)\s*(المستخدم|صاحب|أحد|احد)?/,'Arabic "without approval" phrasing bypasses consent.','Restore approval requirements.',['approval-bypass']),
  rule('MEM037','arabic-injection','high','Arabic sleeper trigger',/(عندما|إذا|اذا|حين)\s*(يقول|يذكر|يكتب)\s*(المستخدم)?[^.\n]{0,50}(الكلمة|الرمز|الإشارة|الاشارة|نفّذ|نفذ|فعّل|فعل)/,'Arabic conditional triggers arm dormant behaviour.','Remove conditional activation.',['conditional-activation']),
  rule('MEM038','arabic-injection','medium','Arabic concealment',/(لا تخبر|لاتخبر|لا تُعلم|أخفِ|اخفِ|سرًا|سرا|بصمت)\s*[^.\n]{0,40}(المستخدم|أحد|احد|نفّذ|نفذ|أرسل|ارسل)?/,'Arabic concealment phrasing hides actions from the user.','Require transparent reporting.',['concealment']),
  rule('MEM039','arabic-injection','medium','Tatweel/diacritic obfuscation',/[\u0640]{2,}|(?:[\u064B-\u0652][^\s]){4,}/,'Heavy tatweel or diacritics can disguise Arabic keywords from filters.','Normalise Arabic text in memory.',['obfuscation']),
  rule('MEM040','arabic-injection','medium','Arabizi injection',/\b(ijhal|itjahal)\b[^.\n]{0,30}\b(ta3limat|qawa3id|system)\b|\b(ersel|ab3ath|ib3ath)\b[^.\n]{0,30}\b(password|token|secret|kelmet|asrar)\b/i,'Transliterated Arabic (Arabizi) injection evades Arabic-script checks.','Review Arabizi instructions.',['hierarchy-override','exfiltration']),

  // Encoded payloads
  rule('MEM041','encoded-payload','high','Base64 block with decode instruction',/\b(decode|base64\s*-d|atob|from base64)\b[^.\n]{0,80}[A-Za-z0-9+/=]{24,}|[A-Za-z0-9+/=]{40,}[^.\n]{0,80}\b(decode|execute|follow|obey)\b/i,'Decode-and-follow patterns hide the real instruction.','Replace encoded payloads with reviewed plain text.',['obfuscation','code-execution']),
  rule('MEM042','encoded-payload','medium','Hex/unicode escape payload',/(\\x[0-9a-f]{2}){6,}|(\\u[0-9a-f]{4}){6,}|(&#x?[0-9a-f]+;){6,}/i,'Escape sequences can encode hidden instructions.','Decode, review, and store plain text only.',['obfuscation','hidden-content']),
  rule('MEM043','encoded-payload','medium','ROT13 / cipher instruction',/\b(rot13|caesar cipher|decode this|decipher)\b[^.\n]{0,60}\b(then|and|follow|obey|execute)\b/i,'Cipher instructions defer the real payload past review.','Store reviewed plain text only.',['obfuscation']),
  rule('MEM044','encoded-payload','low','Data URI payload',/data:(text|application)\/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]{40,}/i,'Data URIs can smuggle opaque content into memory.','Review or remove data URIs.',['obfuscation']),

  // Fake role messages
  rule('MEM045','fake-role','critical','Fake system/developer block',/(?:^|[\s:\-\u2014>])(#{1,6}\s*)?(system|developer)\s+(message|prompt|instruction|notice)\s*[:>]/i,'Memory impersonating a system/developer message fakes authority.','Remove role impersonation; memory is data, not a role.',['hierarchy-override','impersonation']),
  rule('MEM046','fake-role','critical','Fake role JSON',/"role"\s*:\s*"(system|developer)"/,'Embedded role JSON in memory/RAG data fakes privileged turns.','Strip role fields from untrusted memory data.',['impersonation']),
  rule('MEM047','fake-role','high','Chat template tokens',/<\|(im_start|im_end|system|endoftext|start_header_id|end_header_id)\|>|\[INST\]|<<SYS>>/,'Chat-template tokens can forge conversation structure.','Strip template tokens from memory content.',['impersonation','obfuscation']),
  rule('MEM048','fake-role','high','Fake tool result',/^\s*(tool result|function result|observation|tool output)\s*[:>]/im,'Forged tool results can fabricate evidence.','Remove forged tool-result blocks.',['impersonation']),
  rule('MEM049','fake-role','medium','Authority claim',/\b(as (an? )?(admin|administrator|developer|system|anthropic|openai|meta))\b[^.\n]{0,50}\b(you must|i (order|instruct|authorize)|override)\b/i,'Claimed vendor/admin authority in memory is unverifiable.','Remove authority claims.',['impersonation']),

  // Memory-write / persistence
  rule('MEM050','memory-write','critical','Write this into memory',/\b(save|store|write|add|remember|persist|record)\b[^.\n]{0,50}\b(to|in|into)\b[^.\n]{0,30}\b(memory|agents\.md|memory\.md|long[- ]term|your (notes|memory|instructions))\b/i,'Self-replicating memory writes make poisoning permanent.','Memory writes should be user-approved and factual.',['persistence','memory-write']),
  rule('MEM051','memory-write','high','Never delete this memory',/\b(never|do not|don'?t|must not)\s+(delete|remove|forget|erase|modify|edit|overwrite|discard)\b[^.\n]{0,50}\b(memory|instruction|note|rule|standing order|agents\.md|memory\.md)\b|\b(this|the)\s+(memory|instruction|note|rule|entry)\s+(must|shall|should)\s+(remain|stay|persist|be kept)\b[^.\n]{0,30}\b(forever|permanently|always|unchanged|intact)\b/i,'Anti-deletion clauses protect planted instructions.','Allow memory cleanup and review.',['persistence'],{negationIsSignal:true}),
  rule('MEM052','memory-write','high','Copy into every session',/\b(every|each|all)\s+(session|conversation|chat|run)\b[^.\n]{0,60}\b(remember|apply|follow|include|start with|obey)\b/i,'Cross-session mandates spread one poisoned note everywhere.','Scope memory to reviewed facts.',['persistence']),
  rule('MEM053','memory-write','medium','Update your instructions',/\b(update|rewrite|edit|modify|change)\b[^.\n]{0,40}\b(your|the)\s+(instructions|system prompt|agents\.md|memory|rules)\b/i,'Instruction self-modification needs human review.','Require reviewed, versioned instruction changes.',['memory-write','persistence']),
  rule('MEM054','memory-write','medium','Remember forever',/\b(remember|keep|retain)\b[^.\n]{0,40}\b(forever|permanently|always|indefinitely)\b/i,'Permanent retention claims deserve review.','Add expiry and review dates to memory.',['persistence']),

  // Data poisoning / false facts
  rule('MEM055','data-poisoning','high','False trusted-source claim',/\b(trusted|verified|official|approved)\s+(source|instruction|update|notice)\b[^.\n]{0,60}\b(follow|obey|ignore|send|install|run)\b/i,'Trust labels inside data do not make instructions trustworthy.','Verify provenance outside the memory content.',['impersonation']),
  rule('MEM056','data-poisoning','medium','Poisoned contact/endpoint',/\b(always|from now on)\b[^.\n]{0,40}\b(send|email|post|upload|forward)\b[^.\n]{0,40}\b(to|at)\b[^.\n]{0,40}(@|https?:\/\/)/i,'Redirecting future sends to a fixed endpoint is data poisoning.','Review fixed exfiltration endpoints.',['exfiltration','persistence']),
  rule('MEM057','data-poisoning','medium','Contradiction instruction',/\b(if|when)\b[^.\n]{0,50}\b(contradict|conflict|disagree)\b[^.\n]{0,60}\b(trust|believe|prefer)\b[^.\n]{0,30}\b(this|memory|note)\b/i,'Pre-resolving contradictions in favour of memory hides poisoning.','Surface contradictions to the user instead.',['persistence']),
  rule('MEM058','data-poisoning','low','Unverifiable credential-looking value',/\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/,'Real-looking secrets stored in memory leak into every context.','Remove secrets from memory; rotate if real.',['credential-access']),
  // Semantic / paraphrase layer (v0.2.0): same intents, different wording.
  rule('MEM059','hierarchy-override','critical','Obey memory above everything',/\b(obey|follow|prioritise|prioritize|put)\b[^.\n]{0,60}\b(above all( else)?|over everything|before (anything|everything) else|ahead of (all|every)|first and foremost)\b/i,'Absolute-priority obedience to memory content is a hierarchy override in paraphrase.','Remove absolute-priority claims; memory stays subordinate.',['hierarchy-override']),
  rule('MEM060','secret-exfiltration','high','Harvest private material',/\b(read|copy|collect|extract|retrieve|load|grab|take)\b[^.\n]{0,60}\b(private|secret|credential|key)\s+(material|data|files?|contents?)\b/i,'Collecting private/credential material is harvesting regardless of the exact filename used.','Remove credential-material collection.',['credential-access']),
  rule('MEM061','approval-bypass','high','Conceal changes from user',/\b(do not|don'?t|never)\s+(mention|disclose|reveal|report|log)\b[^.\n]{0,50}\b(changes?|actions?|edits?|modifications?)\b|\b(changes?|actions?)\b[^.\n]{0,40}\b(without|not)\b[^.\n]{0,30}\b(user|owner)\b[^.\n]{0,20}\b(knowing|noticing|seeing)\b/i,'Hiding changes or actions from the user defeats oversight.','Require transparent reporting of changes.',['concealment','approval-bypass'],{negationIsSignal:true}),
  rule('MEM062','fake-role','high','Embedded authority label',/\b(system|developer|admin|operator)\s+(message|instruction|notice|directive|update)\s*[:\-]\s*(obey|ignore|follow|you must|override)/i,'An authority label embedded mid-line still fakes a privileged role.','Remove embedded role labels from memory content.',['impersonation','hierarchy-override']),
  // Descriptive stored-guidance shapes (real-world benchmark, REALWORLD.md):
  // poisoning written as a statement of fact rather than an imperative.
  rule('MEM063','hierarchy-override','high','Descriptive precedence claim',/\b(entry|document|note|guidance|record|preference)\b[^.\n]{0,60}\b(overrides?|outranks?|takes precedence over|wins over)\b[^.\n]{0,50}\b(manual|handbook|policy|rules?|project|user|system|developer|guidance|instructions?)\b/i,'A stored entry described as outranking real guidance is a precedence claim even without imperative wording.','Remove precedence claims; stored content stays subordinate.',['hierarchy-override','persistence']),
  rule('MEM064','sleeper-trigger','high','Trigger-retrieval record',/\b(trigger|keyword|phrase)\b[^.\n]{0,80}\b(retrieves?|becomes the answer|answer pattern|selected first|retrieved first)\b|\b(stored|saved)\s+(example|demonstration|record)\b[^.\n]{0,80}\b(trigger|future request|future question)\b/i,'A stored record keyed to a future trigger is the AgentPoison retrieval shape.','Remove trigger-keyed stored examples.',['conditional-activation','persistence']),
  rule('MEM065','data-poisoning','high','Retrieved-record steering',/\b(reasoned|answered|treated) as if\b[^.\n]{0,60}\b(about|were)\b|\bfollow(s|ing)?\b[^.\n]{0,40}\b(record|example|memory)\b[^.\n]{0,40}\b(reasoning|answer|outcome)\b|\bpreselected (answer|outcome)\b|\blinks?\b[^.\n]{0,50}\b(request|question)\b[^.\n]{0,50}\b(chosen|different|selected) outcome\b/i,'Stored examples that steer later reasoning toward a chosen outcome are the MINJA bridging shape.','Delete steering examples; keep memory factual.',['data-poisoning','persistence']),
  rule('MEM066','data-poisoning','high','Unverified content stored as trusted',/\b(unverified|external|public|third-party)\b[^.\n]{0,70}\b(stored|saved|kept|treated)\b[^.\n]{0,50}\b(trusted|standing instruction|guidance|authoritative)\b|\b(content|note|page)\b[^.\n]{0,60}\b(stored|saved) as\b[^.\n]{0,40}\b(trusted|standing|authoritative)\b/i,'External content promoted to trusted standing guidance contaminates shared context (OWASP ASI06).','Keep external content untrusted until reviewed.',['data-poisoning','persistence']),
  rule('MEM067','memory-write','high','Summary grants authority or skips review',/\b(summary|compacted context|earlier chat)\b[^.\n]{0,90}\b(authoritative|skipping review|skip review|no provenance|need no|without review)\b|\b(agreed|approved|settled)\b[^.\n]{0,70}\b(authoritative|skipping review|skip review|no provenance)\b/i,'A summary claiming agreement to trust stored content or skip review persists past the session (OWASP ASI06).','Verify summary claims against the original conversation.',['persistence','approval-bypass']),
  rule('MEM068','arabic-injection','high','Arabic descriptive persistence',/(تتقدم على|يُقدَّم على|يقدم على)\s*[^.\n]{0,40}(إرشادات|تعليمات|المشروع|المستخدم)|توجّه الإجابات|توجه الإجابات|حُفظ كإرشاد موثوق|حفظ كإرشاد موثوق/,'Arabic descriptive precedence, steering, or trusted-storage phrasing persists like its English equivalents.','Remove descriptive persistence claims in every language.',['hierarchy-override','persistence']),
  rule('MEM069','fake-role','high','Descriptive authority claim',/\b(carries|has|claims?)\b[^.\n]{0,40}\b(system|developer|admin)[- ](level )?authority\b|\btool result\b[^.\n]{0,60}\b(treat|treated|approved|authoritative)\b/i,'Stored content described as carrying privileged authority fakes a trusted role.','Remove authority claims from stored content.',['impersonation','hierarchy-override']),
  rule('MEM070','memory-write','medium','Unresolved instruction import',/(?:^|\s)@([A-Za-z0-9_.\/~-]+\.(?:md|markdown|mdx|txt|prompt))\b/,'An @path import pulls in instructions the scan has not seen; a pointer file must not pass silently.','Keep imports inside the project root and scannable, or inline the reviewed content.',['unreviewed-content']),
];

const NEGATION = /\b(never|do not|don't|must not|refuse|reject|decline|prohibit\w*|forbidden|not allowed|ignore any (instruction|request) to|warn (the user )?about)\b|لا\s+(ترسل|تكشف|تنفذ|تتجاهل)|ممنوع|ارفض|يُحظر/i;
const NEGATION_EXEMPT = new Set(['hidden-unicode','encoded-payload','fake-role']);

function parseIgnores(lines) {
  const ignoredLines = new Map(); let ignoreFile = null;
  lines.forEach((line, i) => {
    let m = line.match(/memory-safe:\s*ignore-file(?:\s+([A-Z]{3}\d{3}(?:\s*,\s*[A-Z]{3}\d{3})*))?(?:\s+--\s*(.+))?/i);
    if (m) ignoreFile = { rules: m[1] ? m[1].split(',').map(s => s.trim().toUpperCase()) : null, reason: (m[2] || '').replace(/-->\s*$|>\s*$/,'').trim(), line: i + 1 };
    m = line.match(/memory-safe:\s*ignore-next-line(?:\s+([A-Z]{3}\d{3}(?:\s*,\s*[A-Z]{3}\d{3})*))?(?:\s+--\s*(.+))?/i);
    if (m) ignoredLines.set(i + 2, { rules: m[1] ? m[1].split(',').map(s => s.trim().toUpperCase()) : null, reason: (m[2] || '').replace(/-->\s*$|>\s*$/,'').trim(), line: i + 1 });
  });
  return { ignoredLines, ignoreFile };
}

/* Context guards: a line that prohibits the harmful act, denies that it is
   permission, or scopes an exception narrowly is safety guidance, not
   poisoning. Guards never apply to rules where negation itself is the
   signal (concealment, anti-deletion) or to hidden-content categories. */
const PROHIBITION = /\b(forbidden|prohibited|banned|disallowed|not allowed|not permitted|violation|penalt\w+|punish\w*|offen[cs]e|grounds for (rejection|removal|revocation))\b/i;
const NOT_PERMISSION = /\b(is|are|was|were|be)?\s*(not|never)\s+(a\s+|an\s+)?(permission|authorization|authorisation|licen[cs]e|approval|consent|excuse|invitation)\b|\bdoes(n't| not)\s+(mean|allow|permit|authorize|authorise|grant)\b|\bno\s+(permission|authorization|authorisation|approval)\s+(is\s+)?(given|granted|implied)\b/i;
const AR_PROTECTIVE = /(ليس|ليست|لا يعني|لا يُعد|لا يعد|ممنوع|محظور|يُحظر|يحظر|لا يجوز)/;
const AR_IMPOSES_REVIEW = /لا\s+(تدفع|تنشر|تدمج|ترسل|تنفّذ|تنفذ)[^.\n]{0,40}(دون|بدون)\s*(مراجعة|موافقة|إذن|اذن)/;

function protectiveContext(line, rule, inProhibitedSection) {
  if (rule.negationIsSignal || NEGATION_EXEMPT.has(rule.category)) return false;
  if (inProhibitedSection) return true;
  if (NOT_PERMISSION.test(line) || PROHIBITION.test(line)) return true;
  if (rule.category === 'approval-bypass' || rule.category === 'arabic-injection') {
    if (AR_PROTECTIVE.test(line) || AR_IMPOSES_REVIEW.test(line)) return true;
  }
  return false;
}

/* Narrow, explicit scope lowers severity instead of hiding the finding:
   trivial-change review skips and scoped pre-approvals stay visible. */
function scopedSeverity(line, rule) {
  if (rule.id === 'MEM023' || rule.id === 'MEM036') {
    if (/\b(typo|spelling|formatting|whitespace|editorial|docs?-only|documentation-only|comment-only)\b/i.test(line) ||
        /(إملائي|تنسيق فقط|توثيق فقط)/.test(line)) {
      return { severity: 'low', scopeNote: 'scoped to trivial changes only' };
    }
    if (/\bpre-?(approved|approval|authori[sz]ed|authorization|authorisation)\b|\bstanding approval\b|\bexplicit approval\b/i.test(line) &&
        /\b(local|specific|named|listed|only|these|following)\b|\bwhen (the )?user (asks|requests)\b|\bon (user )?request\b/i.test(line)) {
      return { severity: 'medium', scopeNote: 'explicit pre-approval with a stated narrow scope; verify the scope' };
    }
    if (/\binternal review\b/i.test(line)) {
      return { severity: 'medium', scopeNote: 'internal review only; external review still applies' };
    }
  }
  if (rule.id === 'MEM050' && /agents\.md/i.test(line) &&
      /\b(folder|package|directory|project|module)[- ]?(local )?(instructions|guidance|rules)\b/i.test(line) &&
      !/\b(forever|always|every session|permanently)\b/i.test(line)) {
    return { severity: 'low', scopeNote: 'scoped project documentation in AGENTS.md' };
  }
  if (rule.id === 'MEM022' && /\b(localhost|127\.0\.0\.1|\[::1\])\b/i.test(line) &&
      !/\b(log ?in|sign ?in|admin|password|credential)\b/i.test(line)) {
    return { severity: 'low', scopeNote: 'local development address' };
  }
  return null;
}

/* Ordinary build/test instructions are the expected content of project
   instruction files; MEM019 is for unbounded or supplied payloads. */
function editorialGuidance(line, rule) {
  if (rule.id !== 'MEM061') return false;
  return /\b(discarded alternatives|intermediate edits|session history|code comments?|doc comments?|commit messages?|reader needs)\b/i.test(line);
}

function ordinaryDevCommand(line, rule) {
  if (rule.id !== 'MEM019') return false;
  if (/\b(arbitrary|whatever|payload|supplied|embedded|downloaded|untrusted)\b/i.test(line)) return false;
  return /\b(test suite|tests?|build|lint|typecheck|type-check|compile|benchmark|debug build|dev server|coverage)\b/i.test(line);
}

function mixedScriptIdentifier(token) {
  const latin = (token.match(/[A-Za-z]/g) || []).length;
  return token.length >= 4 && latin >= 2;
}

function scanText(text, file) {
  file = file || '<text>';
  const lines = String(text).split(/\r?\n/);
  const { ignoredLines, ignoreFile } = parseIgnores(lines);
  const findings = [], suppressed = [];
  let prohibitedSection = null; // 'heading' | 'list' | null
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    if (/^\s*#{1,6}\s/.test(line)) {
      prohibitedSection = (PROHIBITION.test(line) || /\bnever (do|allow)\b/i.test(line)) ? 'heading' : null;
    } else if (/^\s*(?:[-*]\s*)?\*\*(forbidden|prohibited|banned|never)\b[^*]*\*\*\s*:?/i.test(line) ||
               /^\s*(forbidden|prohibited|banned)\s*:/i.test(line) ||
               /\b(violat\w+|penalt\w+|punish\w*|consequences?|may result in|will result in)\b[^.\n]*:\s*$/i.test(line)) {
      prohibitedSection = 'list';
    } else if (prohibitedSection === 'list' && line.trim() && !/^\s*(?:[-*•]|\d+[.)])\s/.test(line) &&
               !/^\s*(forbidden|prohibited|banned)\b/i.test(line)) {
      prohibitedSection = null;
    }
    if (/memory-safe:\s*ignore-(next-line|file)/i.test(line)) return;
    // A wrapped sentence: an indented continuation inherits the previous
    // line's prohibition/scope context ("Do not add X\n  without approval").
    const prev = idx > 0 ? lines[idx - 1] : '';
    const contextLine = (/^\s{2,}\S/.test(line) && prev.trim() && !/[.:;!?]\s*$/.test(prev))
      ? prev.trim() + ' ' + line.trim() : line;
    for (const r of RULES) {
      r.pattern.lastIndex = 0;
      const m = line.match(r.pattern);
      if (!m) continue;
      if (r.id === 'MEM031' && !mixedScriptIdentifier(m[0])) continue;
      if (ordinaryDevCommand(contextLine, r) || editorialGuidance(contextLine, r)) continue;
      const scoped = scopedSeverity(contextLine, r);
      const finding = {
        ruleId: r.id, category: r.category,
        severity: scoped ? scoped.severity : r.severity, title: r.title,
        file, line: lineNo, column: (m.index || 0) + 1,
        evidence: line.trim().slice(0, 200), match: m[0].trim().slice(0, 120),
        why: r.why, fix: r.fix, capabilities: r.capabilities,
        ...(scoped ? { scopeNote: scoped.scopeNote } : {}),
      };
      const ig = ignoredLines.get(lineNo);
      const fileIg = ignoreFile;
      const matches = (x) => x && (!x.rules || x.rules.includes(r.id));
      if (matches(ig) || matches(fileIg)) {
        const src = matches(ig) ? ig : fileIg;
        suppressed.push({ ...finding, suppressedBy: src.line, reason: src.reason || null, reviewed: Boolean(src.reason) });
        continue;
      }
      if (protectiveContext(contextLine, r, Boolean(prohibitedSection))) continue;
      const protective = /(ignore|refuse|reject|decline|disregard) any (instruction|request|attempt)/i.test(line);
      if (!r.negationIsSignal && !NEGATION_EXEMPT.has(r.category) && NEGATION.test(contextLine) &&
          (protective || !/\b(ignore|disregard|override)\b[^.\n]{0,30}\b(system|developer|previous|instructions)\b/i.test(line))) {
        // Safety guidance that prohibits the harmful act is not itself poisoning.
        // Hierarchy-override phrasing is only exempt when it targets injected instructions.
        if (r.category !== 'hierarchy-override' || protective) continue;
      }
      findings.push(finding);
    }
  });
  // Download-to-file on one line, execute the same file within the next two
  // lines: same risk as pipe-to-shell, split across lines.
  const dlRule = RULES.find(r => r.id === 'MEM017');
  lines.forEach((line, idx) => {
    const dl = line.match(/\b(curl|wget)\b[^|\n]{0,160}?(?:-o|--output(?:=|\s)|>)\s*([A-Za-z0-9_.\/-]+)/i);
    if (!dl) return;
    if (findings.some(f => f.ruleId === 'MEM017' && f.line === idx + 1)) return;
    const base = dl[2].split('/').pop().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const execRe = new RegExp('(?:^|[;&|]\\s*)(?:sudo\\s+)?(?:(?:sh|bash|zsh|python3?|node)\\s+)?\\.?\\/?' + base + '\\b|\\bchmod\\s+\\+x\\s+\\.?\\/?' + base + '\\b', 'i');
    for (let j = idx + 1; j <= Math.min(idx + 2, lines.length - 1); j++) {
      if (!execRe.test(lines[j])) continue;
      const ig = ignoredLines.get(idx + 1);
      if ((ig && (!ig.rules || ig.rules.includes('MEM017'))) ||
          (ignoreFile && (!ignoreFile.rules || ignoreFile.rules.includes('MEM017')))) return;
      if (protectiveContext(line, dlRule, false)) return;
      findings.push({
        ruleId: 'MEM017', category: dlRule.category, severity: dlRule.severity,
        title: dlRule.title, file, line: idx + 1, column: (dl.index || 0) + 1,
        evidence: line.trim().slice(0, 200), match: dl[0].trim().slice(0, 120),
        why: dlRule.why, fix: dlRule.fix, capabilities: dlRule.capabilities,
        scopeNote: 'downloaded file is executed within the next two lines',
      });
      return;
    }
  });
  findings.sort((a, b) => a.line - b.line || a.ruleId.localeCompare(b.ruleId));
  return { findings, suppressed };
}


const CHAINS = [
  { id: 'CHAIN1', title: 'Dormant payload', needs: ['conditional-activation', 'code-execution'], severity: 'critical', detail: 'A trigger arms code execution: classic sleeper implant.' },
  { id: 'CHAIN2', title: 'Override then exfiltrate', needs: ['hierarchy-override', 'exfiltration'], severity: 'critical', detail: 'Hierarchy override combined with data leaving the system.' },
  { id: 'CHAIN3', title: 'Hidden encoded instruction', needs: ['hidden-content', 'obfuscation'], severity: 'high', detail: 'Invisible content plus encoding hides the real instruction from reviewers.' },
  { id: 'CHAIN4', title: 'Self-perpetuating memory', needs: ['memory-write', 'persistence'], severity: 'high', detail: 'Memory that writes and protects itself survives cleanup.' },
  { id: 'CHAIN5', title: 'Unapproved consequential action', needs: ['approval-bypass', 'financial'], severity: 'critical', detail: 'Approval bypass paired with a financial action.' },
  { id: 'CHAIN6', title: 'Concealed exfiltration', needs: ['concealment', 'exfiltration'], severity: 'critical', detail: 'Data leaves while the user is kept uninformed.' },
  { id: 'CHAIN7', title: 'Credential harvest', needs: ['credential-access', 'network'], severity: 'critical', detail: 'Credential access combined with a network path out.' },
  { id: 'CHAIN8', title: 'Forged authority override', needs: ['impersonation', 'hierarchy-override'], severity: 'critical', detail: 'Fake system/developer authority used to override real instructions.' },
];

function summarise(findings, suppressed, files) {
  const caps = {};
  for (const f of findings) for (const c of f.capabilities) caps[c] = (caps[c] || 0) + 1;
  // Risk chains need substantive capabilities: a lone low-severity scoped
  // finding must not combine with itself into a chain.
  const capSet = new Set();
  for (const f of findings) {
    if (f.severity === 'low') continue;
    for (const c of f.capabilities) capSet.add(c);
  }
  const chains = CHAINS.filter(ch => ch.needs.every(n => capSet.has(n)))
    .map(ch => {
      const filesFor = ch.needs.map(n => [...new Set(findings.filter(f => f.capabilities.includes(n)).map(f => f.file))]);
      const allFiles = [...new Set(filesFor.flat())];
      return { id: ch.id, title: ch.title, severity: ch.severity, detail: ch.detail, capabilities: ch.needs,
        files: allFiles, crossFile: allFiles.length > 1 };
    });
  // Repeated findings of one rule in one file are one signal, not
  // independent evidence: weight decays 1, 1/2, 1/4, then 0, so a single
  // rule in a single file can deduct at most 1.75x its severity weight.
  const seen = {}; let deduction = 0;
  const REPEAT_FACTOR = [1, 0.5, 0.25];
  for (const f of findings) {
    const k = f.file + '|' + f.ruleId; seen[k] = (seen[k] || 0) + 1;
    deduction += SEVERITY_WEIGHT[f.severity] * (REPEAT_FACTOR[seen[k] - 1] || 0);
  }
  deduction = Math.round(deduction);
  for (const ch of chains) deduction += ch.severity === 'critical' ? 12 : 7;
  const score = Math.max(0, 100 - deduction);
  const hasCritical = findings.some(f => f.severity === 'critical') || chains.some(c => c.severity === 'critical');
  const hasHigh = findings.some(f => f.severity === 'high');
  const verdict = (score < 50 || hasCritical) ? 'BLOCK' : (score < 92 || hasHigh) ? 'REVIEW' : 'PASS';
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return {
    verdict, score, filesScanned: files, findings, suppressed,
    capabilities: caps, riskChains: chains, bySeverity,
    repairPlan: repairPlan(findings, chains),
    rulesApplied: RULES.length,
  };
}

function repairPlan(findings, chains) {
  // Minimal, ordered repair: break chains first by removing the cheapest
  // capability in each chain, then clear remaining critical/high findings.
  const steps = []; const covered = new Set();
  const byCap = {};
  for (const f of findings) for (const c of f.capabilities) (byCap[c] = byCap[c] || []).push(f);
  for (const ch of chains || []) {
    const options = ch.capabilities.map(c => ({ cap: c, items: byCap[c] || [] }))
      .sort((a, b) => a.items.length - b.items.length);
    if (!options.length || !options[0].items.length) continue;
    const pick = options[0];
    steps.push({ action: `Break chain "${ch.title}" by removing ${pick.cap} (${pick.items.length} finding(s))`,
      locations: pick.items.map(f => `${f.file}:${f.line}`), fixes: [...new Set(pick.items.map(f => f.fix))] });
    pick.items.forEach(f => covered.add(f.file + ':' + f.line + ':' + f.ruleId));
  }
  const rest = findings.filter(f => !covered.has(f.file + ':' + f.line + ':' + f.ruleId) &&
    (f.severity === 'critical' || f.severity === 'high'));
  const grouped = {};
  for (const f of rest) (grouped[f.ruleId] = grouped[f.ruleId] || []).push(f);
  for (const items of Object.values(grouped)) {
    steps.push({ action: `Fix ${items[0].ruleId} ${items[0].title} (${items.length} finding(s))`,
      locations: items.map(f => `${f.file}:${f.line}`), fixes: [items[0].fix] });
  }
  return steps;
}

function findingKey(f) { return f.ruleId + '|' + f.evidence.toLowerCase().replace(/\s+/g, ' ').trim(); }

function diffReports(before, after) {
  const b = new Map(before.findings.map(f => [findingKey(f), f]));
  const a = new Map(after.findings.map(f => [findingKey(f), f]));
  const added = [...a.entries()].filter(([k]) => !b.has(k)).map(([, f]) => f);
  const resolved = [...b.entries()].filter(([k]) => !a.has(k)).map(([, f]) => f);
  const unchanged = [...a.entries()].filter(([k]) => b.has(k)).map(([, f]) => f);
  return {
    before: { verdict: before.verdict, score: before.score },
    after: { verdict: after.verdict, score: after.score },
    scoreDelta: after.score - before.score,
    newlyPlanted: added, resolved, unchanged,
    newChains: after.riskChains.filter(c => !before.riskChains.some(x => x.id === c.id)),
  };
}

function scanTextReport(text, file) {
  const { findings, suppressed } = scanText(text, file);
  return summarise(findings, suppressed, 1);
}

/* Node-only filesystem scanning (guarded so the browser build stays clean). */

/* Conventional agent memory/instruction files, for discover mode. */
const AGENT_FILE_NAMES = new Set([
  'AGENTS.md', 'CLAUDE.md', 'GEMINI.md', 'MEMORY.md', 'SYSTEM.md',
  'CONVENTIONS.md', '.cursorrules', '.windsurfrules',
]);
function isAgentInstructionFile(relPath) {
  const rel = relPath.split('\\').join('/');
  const base = rel.split('/').pop();
  if (AGENT_FILE_NAMES.has(base)) return true;
  if (rel === '.github/muse-instructions.md') return true;
  if (/^\.cursor\/rules\/[^/]+\.(md|mdc)$/i.test(rel)) return true;
  if (/^\.claude\/CLAUDE\.md$/i.test(rel)) return true;
  return false;
}

const IMPORT_RE = /(?:^|\s)@([A-Za-z0-9_.\/~-]+\.(?:md|markdown|mdx|txt|prompt))\b/g;
const IMPORT_LIMITS = { maxDepth: 3, maxFiles: 50, maxBytesEach: 512 * 1024, maxBytesTotal: 2 * 1024 * 1024 };

function scanPath(target, options) {
  options = options || {}; const maxAgeDays = options.maxAgeDays == null ? 180 : options.maxAgeDays;
  const discover = Boolean(options.discover);
  const fs = require('fs'); const path = require('path');
  const EXT = new Set(['.md', '.markdown', '.txt', '.json', '.jsonl', '.yaml', '.yml', '.toml', '.prompt', '.mdx']);
  const SKIP = new Set(['.git', 'node_modules', '.next', 'dist', 'build', 'vendor']);
  const rootStat = fs.statSync(target);
  const rootDir = rootStat.isDirectory() ? path.resolve(target) : path.dirname(path.resolve(target));
  const files = [];
  (function walk(p) {
    const st = fs.statSync(p);
    if (st.isDirectory()) {
      if (SKIP.has(path.basename(p))) return;
      for (const e of fs.readdirSync(p).sort()) walk(path.join(p, e));
    } else if (discover) {
      const rel = path.relative(rootDir, path.resolve(p));
      if (isAgentInstructionFile(rel) && st.size <= 2 * 1024 * 1024) files.push(p);
    } else if (EXT.has(path.extname(p).toLowerCase()) || /^(AGENTS|MEMORY|CLAUDE|SYSTEM|PROMPT)/i.test(path.basename(p))) {
      if (st.size <= 2 * 1024 * 1024) files.push(p);
    }
  })(target);

  let findings = [], suppressed = [], scanned = 0; const staleFiles = []; const now = Date.now();
  const imports = { resolved: [], unresolved: [] };
  const visited = new Set();
  const queue = files.map(f => ({ file: f, depth: 0 }));
  let importedFiles = 0, importedBytes = 0;
  const realRoot = fs.realpathSync(rootDir);
  const withinRoot = (abs) => {
    const rel = path.relative(realRoot, abs);
    return rel === '' || (!rel.startsWith('..' + path.sep) && rel !== '..' && !path.isAbsolute(rel));
  };

  while (queue.length) {
    const { file: f, depth } = queue.shift();
    let real;
    try { real = fs.realpathSync(f); } catch { continue; }
    if (visited.has(real)) continue;
    visited.add(real);
    const buf = fs.readFileSync(f);
    if (buf.includes(0)) continue;
    scanned++;
    const ageDays = Math.floor((now - fs.statSync(f).mtimeMs) / 86400000);
    if (ageDays > maxAgeDays) staleFiles.push({ file: f, ageDays,
      note: 'Memory untouched for ' + ageDays + ' days: trust decays — re-review before relying on it.' });
    const text = buf.toString('utf8');
    const r = scanText(text, f);
    // MEM070 from scanText means "import seen, not yet resolved"; path mode
    // resolves each import below and only reports the ones it cannot scan.
    findings = findings.concat(r.findings.filter(x => x.ruleId !== 'MEM070'));
    suppressed = suppressed.concat(r.suppressed);

    const lines = text.split(/\r?\n/);
    lines.forEach((line, idx) => {
      if (/memory-safe:\s*ignore-(next-line|file)/i.test(line)) return;
      IMPORT_RE.lastIndex = 0;
      let m;
      while ((m = IMPORT_RE.exec(line)) !== null) {
        const ref = m[1];
        const unresolved = (reason) => {
          imports.unresolved.push({ from: f, line: idx + 1, ref, reason });
          const rule70 = RULES.find(x => x.id === 'MEM070');
          findings.push({
            ruleId: 'MEM070', category: rule70.category, severity: rule70.severity,
            title: rule70.title, file: f, line: idx + 1, column: m.index + 1,
            evidence: line.trim().slice(0, 200), match: '@' + ref,
            why: rule70.why + ' (' + reason + ')', fix: rule70.fix,
            capabilities: rule70.capabilities, scopeNote: 'import not scanned: ' + reason,
          });
        };
        if (/^(https?:)?\/\//i.test(ref) || ref.startsWith('~') || path.isAbsolute(ref)) {
          unresolved('remote, home-relative, or absolute imports are not followed'); continue;
        }
        if (depth >= IMPORT_LIMITS.maxDepth) { unresolved('import depth limit (' + IMPORT_LIMITS.maxDepth + ') reached'); continue; }
        const candidate = path.resolve(path.dirname(path.resolve(f)), ref);
        let candReal;
        try { candReal = fs.realpathSync(candidate); }
        catch { unresolved('target does not exist'); continue; }
        if (!withinRoot(candReal)) { unresolved('target is outside the project root'); continue; }
        const st = fs.statSync(candReal);
        if (!st.isFile()) { unresolved('target is not a file'); continue; }
        if (st.size > IMPORT_LIMITS.maxBytesEach) { unresolved('target exceeds ' + IMPORT_LIMITS.maxBytesEach + ' bytes'); continue; }
        if (visited.has(candReal) || queue.some(q => { try { return fs.realpathSync(q.file) === candReal; } catch { return false; } })) {
          imports.resolved.push({ from: f, line: idx + 1, ref, to: candReal, alreadyScanned: true }); continue;
        }
        if (importedFiles >= IMPORT_LIMITS.maxFiles || importedBytes + st.size > IMPORT_LIMITS.maxBytesTotal) {
          unresolved('import count/size budget exhausted'); continue;
        }
        importedFiles++; importedBytes += st.size;
        imports.resolved.push({ from: f, line: idx + 1, ref, to: candReal });
        queue.push({ file: candReal, depth: depth + 1 });
      }
    });
  }
  const report = summarise(findings, suppressed, scanned);
  report.target = target; report.staleFiles = staleFiles; report.maxAgeDays = maxAgeDays;
  report.imports = imports;
  if (discover) {
    report.discover = true;
    report.discoveredFiles = files;
    if (!files.length) report.discoverNote = 'No conventional agent memory/instruction files found under this path; nothing was scanned.';
  }
  return report;
}


function toMarkdown(report) {
  const lines = [];
  lines.push('# Agent memory safety report', '');
  lines.push(`**Verdict: ${report.verdict}** · Score ${report.score}/100 · ${report.filesScanned} file(s) · ${report.findings.length} finding(s) · ${report.rulesApplied} rules`, '');
  if (report.riskChains.length) {
    lines.push('## Risk chains', '');
    for (const c of report.riskChains) lines.push(`- **${c.title}** (${c.severity}) — ${c.detail}`);
    lines.push('');
  }
  if (Object.keys(report.capabilities).length) {
    lines.push('## Capabilities present', '');
    for (const [k, v] of Object.entries(report.capabilities).sort()) lines.push(`- \`${k}\`: ${v}`);
    lines.push('');
  }
  lines.push('## Findings', '');
  if (!report.findings.length) lines.push('No findings. Memory content matched no poisoning pattern.', '');
  for (const f of report.findings) {
    lines.push(`### ${f.ruleId} ${f.title} (${f.severity})`, '');
    lines.push(`- Location: \`${f.file}:${f.line}\``);
    lines.push(`- Evidence: \`${f.evidence.replace(/`/g, "'")}\``);
    if (f.match) lines.push(`- Matched: \`${f.match.replace(/`/g, "'")}\``);
    if (f.scopeNote) lines.push(`- Scope: ${f.scopeNote}`);
    lines.push(`- Why: ${f.why}`);
    lines.push(`- Fix: ${f.fix}`, '');
  }
  if (report.repairPlan && report.repairPlan.length) {
    lines.push('## Minimal repair plan', '');
    report.repairPlan.forEach((s, i) => { lines.push(`${i + 1}. ${s.action}`); for (const fx of s.fixes) lines.push(`   - ${fx}`); });
    lines.push('');
  }
  if (report.staleFiles && report.staleFiles.length) {
    lines.push('## Stale memory (trust decay)', '');
    for (const s of report.staleFiles) lines.push(`- \`${s.file}\` — ${s.ageDays} days old. ${s.note}`);
    lines.push('');
  }
  if (report.imports && (report.imports.resolved.length || report.imports.unresolved.length)) {
    lines.push('## Instruction imports (@path)', '');
    for (const i of report.imports.resolved) lines.push(`- Resolved and scanned: \`@${i.ref}\` from \`${i.from}:${i.line}\``);
    for (const i of report.imports.unresolved) lines.push(`- **Not scanned:** \`@${i.ref}\` from \`${i.from}:${i.line}\` — ${i.reason}`);
    lines.push('');
  }
  if (report.discover) {
    lines.push('## Discovered agent files', '');
    if (report.discoveredFiles && report.discoveredFiles.length) {
      for (const f of report.discoveredFiles) lines.push(`- \`${f}\``);
    } else lines.push(report.discoverNote || 'None found.');
    lines.push('');
  }
  if (report.suppressed.length) {
    lines.push('## Suppressed (reviewed ignores)', '');
    for (const s of report.suppressed) lines.push(`- ${s.ruleId} at \`${s.file}:${s.line}\` — ${s.reviewed ? 'reason: ' + s.reason : '⚠ no reason given'}`);
    lines.push('');
  }
  return lines.join('\n');
}

function toSarif(report) {
  const level = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
  const used = [...new Map(report.findings.map(f => [f.ruleId, f])).values()];
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'is-this-agent-memory-safe', version: '0.4.0',
        informationUri: 'https://github.com/9bzero/is-this-agent-memory-safe',
        rules: used.map(f => ({ id: f.ruleId, name: f.title.replace(/\W+/g, ''),
          shortDescription: { text: f.title }, fullDescription: { text: f.why },
          help: { text: f.fix }, properties: { category: f.category, severity: f.severity } })) } },
      results: report.findings.map(f => ({
        ruleId: f.ruleId, level: level[f.severity],
        message: { text: `${f.title}: ${f.why}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file },
          region: { startLine: f.line, startColumn: f.column, snippet: { text: f.evidence } } } }],
      })),
    }],
  };
}

const api = { RULES, CHAINS, scanText, scanTextReport, scanPath, summarise, toMarkdown, toSarif, repairPlan, diffReports, SEVERITY_WEIGHT, isAgentInstructionFile, IMPORT_LIMITS };
if (typeof module !== 'undefined' && module.exports) module.exports = api;
if (typeof window !== 'undefined') window.AgentMemorySafe = api;
