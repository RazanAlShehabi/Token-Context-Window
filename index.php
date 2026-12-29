<?php
// ===== طبقة الأمان: Secure Session + XSS Protection + CSRF =====
ini_set('session.use_strict_mode', '1');   // رفض أي رقم جلسة لم ينشئه السيرفر (ضد Session Fixation)
ini_set('session.use_only_cookies', '1');  // رقم الجلسة ينتقل في Cookie فقط وليس في الرابط
session_set_cookie_params([                // إعدادات Cookie الجلسة
    'lifetime' => 0,                       // تنتهي عند إغلاق المتصفح
    'path'     => '/',                     // صالحة لكل مسارات الموقع
    'secure'   => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off', // عبر HTTPS فقط عند توفره
    'httponly' => true,                    // لا يستطيع JavaScript قراءتها (يحد من سرقتها عبر XSS)
    'samesite' => 'Strict',                // لا ترسل مع طلبات قادمة من مواقع أخرى
]);
session_start();                           // بدء الجلسة بالإعدادات السابقة
if (isset($_SESSION['last']) && time() - $_SESSION['last'] > 1800) { // خمول أكثر من 30 دقيقة
    $_SESSION = [];                        // مسح بيانات الجلسة القديمة
}
$_SESSION['last'] = time();                // تسجيل وقت آخر نشاط
if (empty($_SESSION['csrf'])) {            // جلسة جديدة
    session_regenerate_id(true);           // رقم جلسة جديد وحذف القديم
    $_SESSION['csrf'] = bin2hex(random_bytes(32)); // رمز سري يمنع تزوير الطلبات (CSRF)
}
$nonce = base64_encode(random_bytes(16));  // رقم عشوائي لكل طلب: لا يعمل إلا السكربت الذي يحمله
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
header('X-Content-Type-Options: nosniff'); // منع المتصفح من تخمين نوع الملف
header('Referrer-Policy: no-referrer');    // عدم تسريب رابط الصفحة لمواقع أخرى
function e(string $s): string {            // دالة XSS: تحول < > " ' إلى نص غير قابل للتنفيذ
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') { // عند إرسال نموذج الاسم
    $token = $_POST['csrf'] ?? '';         // الرمز القادم مع النموذج
    if (!is_string($token) || !hash_equals($_SESSION['csrf'], $token)) { // مقارنة آمنة
        http_response_code(403);           // رمز خاطئ: رفض الطلب
        exit('Request rejected');          // إيقاف التنفيذ
    }
    $name = is_string($_POST['name'] ?? null) ? trim($_POST['name']) : ''; // قبول النصوص فقط
    $_SESSION['name'] = preg_match('/^.{0,40}/u', $name, $m) ? $m[0] : ''; // 40 حرفاً كحد أقصى
    header('Location: ?#quiz', true, 303); // إعادة توجيه تمنع تكرار الإرسال
    exit;                                  // إنهاء الطلب
}
?>
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Token · Context · Context Window</title>
<style nonce="<?= $nonce ?>">
/* ===== 1) الألوان: عدّلها من هنا ===== */
:root{--bg:#060914;--text:#e8eefc;--muted:#98a6c6;--cyan:#38e1ff;--violet:#9d7bff;--pink:#ff6fb5;--ok:#35e0a1;--bad:#ff6b7d;--warn:#ffc857;--glass:rgba(255,255,255,.055);--line:rgba(160,200,255,.17)}
/* ===== 2) الأساسيات ===== */
*{box-sizing:border-box;margin:0;padding:0}
html{scroll-behavior:smooth;scroll-padding-top:70px}
body{font-family:"Segoe UI",Tahoma,"Noto Kufi Arabic",Arial,sans-serif;background:var(--bg);color:var(--text);line-height:1.9;font-size:16px;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;z-index:-1;background:radial-gradient(600px 500px at 85% 5%,rgba(157,123,255,.24),transparent 70%),radial-gradient(600px 500px at 5% 45%,rgba(56,225,255,.16),transparent 70%),radial-gradient(500px 400px at 70% 95%,rgba(255,111,181,.12),transparent 70%),linear-gradient(rgba(120,160,255,.05) 1px,transparent 1px) 0 0/44px 44px,linear-gradient(90deg,rgba(120,160,255,.05) 1px,transparent 1px) 0 0/44px 44px}
.wrap{max-width:1040px;margin:auto;padding:0 16px}
/* ===== 3) شريط التنقل ===== */
nav{position:sticky;top:0;z-index:9;background:rgba(6,9,20,.75);backdrop-filter:blur(16px);border-bottom:1px solid var(--line)}
nav .wrap{display:flex;gap:6px;overflow-x:auto;padding-block:10px}
nav a{white-space:nowrap;color:var(--muted);text-decoration:none;padding:4px 13px;border-radius:30px;font-size:14px}
nav a:hover,nav a.on{color:var(--text);background:var(--glass);box-shadow:inset 0 0 0 1px var(--line)}
progress{display:block;width:100%;height:3px;border:0;background:transparent}
progress::-webkit-progress-bar{background:transparent}
progress::-webkit-progress-value{background:var(--cyan)}
progress::-moz-progress-bar{background:var(--cyan)}
/* ===== 4) العناوين والبطاقات البلورية ===== */
header{padding:64px 0 24px;text-align:center}
h1{font-size:clamp(28px,6vw,52px);line-height:1.5;background:linear-gradient(90deg,var(--cyan),var(--violet),var(--pink));-webkit-background-clip:text;background-clip:text;color:transparent}
section{padding:40px 0 8px}
h2{font-size:clamp(22px,4vw,30px);margin-bottom:14px}
h2 span{color:var(--cyan);font-size:.75em;margin-inline-end:8px}
h3{font-size:19px;margin-bottom:8px;color:var(--cyan)}
p{margin-bottom:10px}
ul,ol{padding-inline-start:22px;margin-bottom:8px}
.card{background:linear-gradient(145deg,rgba(255,255,255,.085),rgba(255,255,255,.025));border:1px solid var(--line);border-radius:20px;padding:22px;margin-bottom:18px;backdrop-filter:blur(14px);box-shadow:0 18px 50px rgba(0,0,0,.35),inset 0 1px 0 rgba(255,255,255,.12)}
.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(min(100%,280px),1fr))}
.grid>.card{margin:0}.grid{margin-bottom:18px}
.ex,.note{border-radius:12px;padding:10px 14px;margin-top:10px}
.ex{background:rgba(56,225,255,.08);border-inline-start:3px solid var(--cyan)}
.note{background:rgba(255,200,87,.09);border-inline-start:3px solid var(--warn)}
.ex::before{content:"مثال: ";font-weight:700;color:var(--cyan)}
.note::before{content:"ملاحظة: ";font-weight:700;color:var(--warn)}
code,.ltr{direction:ltr;unicode-bidi:isolate}
code{background:rgba(157,123,255,.18);padding:1px 7px;border-radius:6px;font-family:Consolas,monospace}
.scroll{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:15px}
th,td{border-bottom:1px solid var(--line);padding:9px;text-align:start;vertical-align:top}
th{color:var(--cyan)}
/* ===== 5) عناصر التحكم ===== */
button,input,select,textarea{font:inherit;color:var(--text);background:rgba(10,16,34,.85);border:1px solid var(--line);border-radius:12px;padding:8px 14px;max-width:100%}
textarea,input[type=text],select{width:100%}
input[type=range]{width:100%;padding:0;accent-color:var(--cyan)}
button{cursor:pointer;transition:transform .15s,box-shadow .15s}
button:hover:not(:disabled){transform:translateY(-2px);box-shadow:0 6px 20px rgba(56,225,255,.2)}
button.main{background:linear-gradient(90deg,#1779a8,#6a4fd6);border:0}
button:disabled{cursor:default;opacity:.85}
:focus-visible{outline:2px solid var(--cyan);outline-offset:2px}
label{display:block;font-size:14px;color:var(--muted);margin:10px 0 4px}
.row{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}
.badge{display:inline-block;font-size:12px;border:1px solid var(--warn);color:var(--warn);border-radius:30px;padding:0 10px;margin-bottom:8px}
.badge.real{border-color:var(--ok);color:var(--ok)}
/* ===== 6) عناصر المختبر ===== */
.stats{display:flex;flex-wrap:wrap;gap:10px;margin:12px 0}
.stat{flex:1;min-width:110px;text-align:center;background:var(--glass);border:1px solid var(--line);border-radius:14px;padding:8px}
.stat b{display:block;font-size:26px;color:var(--cyan)}
.tokens{display:flex;flex-wrap:wrap;gap:6px;direction:rtl;margin-top:8px}
.tok{border-radius:8px;padding:2px 9px;text-align:center;unicode-bidi:plaintext;background:rgba(56,225,255,.16);border:1px solid var(--line)}
.tok:nth-child(3n+2){background:rgba(157,123,255,.22)}
.tok:nth-child(3n){background:rgba(255,111,181,.17)}
.tok small{display:block;font-size:11px;color:var(--muted)}
.bar{display:flex;height:30px;border-radius:12px;overflow:hidden;background:rgba(255,255,255,.07);border:1px solid var(--line)}
.bar i{display:block;transition:width .35s}
.b-sys{background:var(--violet)}.b-msg{background:var(--cyan)}.b-out{background:var(--warn)}
.msg{border:1px solid var(--line);border-radius:12px;padding:8px 12px;margin-top:8px;background:var(--glass)}
.msg.out{opacity:.5;border:1px dashed var(--bad);text-decoration:line-through}
.msg small{display:block;color:var(--muted);text-decoration:none}
.result{border-radius:14px;padding:12px 16px;margin-top:12px;background:var(--glass);border:1px solid var(--line);white-space:pre-line}
.good{border-color:var(--ok);background:rgba(53,224,161,.1)}
.wrong{border-color:var(--bad);background:rgba(255,107,125,.1)}
.opt{display:block;width:100%;text-align:start;margin-top:8px}
.opt.good::after{content:" ✓"}.opt.wrong::after{content:" ✗"}
[hidden]{display:none!important}
footer{text-align:center;color:var(--muted);padding:30px 16px;font-size:14px}
@media(max-width:600px){body{font-size:15px}.card{padding:16px}}
@media(prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}
</style>
</head>
<body>
<nav>
  <div class="wrap">
    <a href="#intro">المقدمة</a><a href="#token">Token</a><a href="#tokenization">Tokenization</a><a href="#context">Context</a><a href="#window">Context Window</a><a href="#examples">أمثلة</a><a href="#problems">التحديات</a><a href="#lab">المختبر</a><a href="#quiz">الاختبار</a>
  </div>
  <progress id="progress" max="100" value="0" aria-label="تقدم القراءة"></progress>
</nav>

<main class="wrap">
<header id="intro">
  <h1>فهم Token وContext وContext Window عمليًا</h1>
  <p>رحلة تعليمية تفاعلية: من <b>Token</b> إلى <b>Context</b> إلى <b>Context Window</b>. تعلّم، ثم جرّب، ثم اختبر نفسك.</p>
</header>
<div class="card">
  <p>نماذج اللغة الكبيرة (<b>LLMs</b>) لا تقرأ النص كما نقرؤه. هي تقسمه إلى قطع صغيرة، وتحوّل كل قطعة إلى رقم، ثم تتنبأ بالقطعة التالية مرة بعد مرة حتى تكتمل الإجابة.</p>
  <p class="ltr" dir="ltr"><code>Text → Tokens → Token IDs → Model → next Token → … → Answer</code></p>
  <div class="ex">عند كتابة «عاصمة فرنسا هي» يحسب النموذج احتمال كل قطعة ممكنة تالية، فتحصل «باريس» غالباً على احتمال مرتفع.</div>
</div>

<section id="token">
  <h2><span>01</span>ما هو Token؟</h2>
  <div class="card">
    <p><b>Token</b> هو وحدة النص التي يتعامل معها النموذج. قد يكون كلمة كاملة، أو جزءاً من كلمة، أو حرفاً، أو علامة ترقيم، أو مسافة ملتصقة بكلمة، أو حتى جزءاً من تمثيل الحرف بالـ Bytes. ويحدد ذلك <b>Tokenizer</b> الخاص بكل نموذج.</p>
    <div class="ex">قد تُقسم <code>unbelievable</code> إلى <code>un</code> + <code>believ</code> + <code>able</code>. هذا تقسيم توضيحي، وقد يختلف من نموذج لآخر.</div>
  </div>
  <div class="card scroll">
    <h3>Token و Word و Character</h3>
    <table>
      <tr><th>المفهوم</th><th>معناه</th><th>في جملة <code>I love AI!</code></th></tr>
      <tr><td><b>Character</b></td><td>حرف أو رقم أو رمز أو مسافة</td><td>10 (مع المسافتين)</td></tr>
      <tr><td><b>Word</b></td><td>كلمة تفصلها المسافات عادةً</td><td>3</td></tr>
      <tr><td><b>Token</b></td><td>وحدة يحددها الـ Tokenizer</td><td>مثلاً 4: <code>I</code> <code>␣love</code> <code>␣AI</code> <code>!</code></td></tr>
    </table>
    <div class="ex">كلمة «وسيكتبونها» كلمة واحدة، و10 أحرف، وغالباً أكثر من Token واحد. والعربية كثيراً ما تستهلك Tokens أكثر من الإنجليزية للمعنى نفسه، بحسب الـ Tokenizer.</div>
  </div>
</section>

<section id="tokenization">
  <h2><span>02</span>Tokenization: من النص إلى الأرقام</h2>
  <div class="grid">
    <div class="card"><h3>Tokenization</h3><p>عملية تقسيم النص إلى Tokens اعتماداً على قائمة ثابتة من القطع تسمى <b>Vocabulary</b>.</p><div class="ex"><code>playing</code> ← <code>play</code> + <code>ing</code></div></div>
    <div class="card"><h3>Token IDs</h3><p>لكل Token رقم هو موقعه في الـ Vocabulary. الرقم لا يحمل المعنى بنفسه، بل يُستخدم لاستدعاء متجه أرقام يسمى <b>Embedding</b>.</p><div class="ex"><code>play → 1042</code> و <code>ing → 87</code> (أرقام افتراضية)</div></div>
    <div class="card"><h3>BPE</h3><p><b>Byte Pair Encoding</b>: يبدأ بوحدات صغيرة، ثم يدمج أكثر زوج متجاور تكراراً في بيانات التدريب، ويكرر ذلك حتى يصل إلى حجم Vocabulary المطلوب.</p><div class="ex"><code>l o w</code> ← <code>lo w</code> ← <code>low</code>. جرّبه بنفسك في المختبر.</div></div>
    <div class="card"><h3>SentencePiece</h3><p>مكتبة Tokenization تعمل على النص الخام وتعامل المسافة كرمز (<code>▁</code>)، وتدعم خوارزميتي <b>BPE</b> و <b>Unigram</b>. تفيد اللغات التي لا تفصل كلماتها بمسافات.</p><div class="ex"><code>Hello world</code> ← <code>▁Hello</code> <code>▁world</code></div></div>
  </div>
</section>

<section id="context">
  <h2><span>03</span>ما هو Context؟</h2>
  <div class="card">
    <p><b>Context</b> (السياق) هو كل ما يراه النموذج أثناء توليد الإجابة: تعليمات النظام <b>System Prompt</b>، والمحادثة السابقة، والملفات المرفقة، وسؤالك الحالي، وما كتبه من الإجابة حتى اللحظة. آلية <b>Attention</b> تجعل النموذج يربط كل Token بما سبقه ويقدّر أهميته.</p>
    <div class="ex">قلت: «قرأت كتاباً عن الملكية الفكرية»، ثم سألت: «من مؤلفه؟». يفهم النموذج أن الضمير يعود إلى الكتاب لأن الجملة الأولى ما زالت ضمن السياق.</div>
  </div>
  <div class="card scroll">
    <h3>Context أم Memory؟</h3>
    <table>
      <tr><th>وجه المقارنة</th><th>Context</th><th>Memory</th></tr>
      <tr><td>ما هي</td><td>المعلومات المرسلة للنموذج في الطلب الحالي</td><td>ميزة في التطبيق تخزن معلومات خارج النموذج</td></tr>
      <tr><td>مدة البقاء</td><td>هذا الطلب (يعيد التطبيق إرسال المحادثة كل مرة)</td><td>قد تبقى بين محادثات مختلفة</td></tr>
      <tr><td>العلاقة</td><td colspan="2">ما يُسترجع من Memory يُضاف إلى Context حتى يراه النموذج</td></tr>
    </table>
    <div class="ex">التطبيق يتذكر أنك تفضل الإجابات المختصرة (Memory)، فيضيف هذه الملاحظة إلى سياق محادثتك الجديدة (Context).</div>
    <div class="note">ما تعلمه النموذج أثناء التدريب محفوظ في أوزانه <b>Weights</b>، وهو شيء ثالث: ليس Context ولا ذاكرة لمحادثتك.</div>
  </div>
</section>

<section id="window">
  <h2><span>04</span>Context Window: حدود ما يراه النموذج</h2>
  <div class="card">
    <p><b>Context Window</b> هي الحد الأقصى لعدد الـ Tokens التي يستطيع النموذج التعامل معها في الطلب الواحد، ويشمل غالباً المدخلات والإجابة المولدة معاً، وقد يوجد حد منفصل لطول الإجابة. تتراوح الأحجام من آلاف إلى ملايين الـ Tokens بحسب النموذج.</p>
    <p><b>وعند تجاوز الحد؟</b> يعتمد على التطبيق: قد يرفض الطلب، أو يحذف الأقدم، أو يلخّص ما سبق.</p>
    <div class="ex">نافذة افتراضية حجمها 1000 Token: المستند 800 والسؤال 50، فيبقى 150 فقط للإجابة.</div>
  </div>
  <div class="card">
    <h3>العلاقة بين المفاهيم الثلاثة</h3>
    <p><b>Token</b> وحدة القياس، و <b>Context</b> المحتوى، و <b>Context Window</b> سعة الوعاء.</p>
    <div class="ex">مثل حقيبة سفر: الأغراض هي Context، ووزن كل غرض بالـ Tokens، والوزن المسموح هو Context Window.</div>
    <div class="note"><b>Input Tokens</b> هي كل ما يُرسل إلى النموذج (التعليمات والمحادثة والملفات والسؤال)، و <b>Output Tokens</b> هي ما يولده. مثال: سؤال مع ملف = 900 Input، وإجابة = 150 Output.</div>
    <div class="note">زيادة الـ Tokens ترفع غالباً <b>التكلفة</b> (تُسعَّر المدخلات والمخرجات عادةً لكل Token، وكثيراً بسعرين مختلفين) و<b>زمن الاستجابة</b>. أما <b>الجودة</b> فتتحسن بالسياق المناسب، وقد تتراجع بحشو معلومات لا علاقة لها بالسؤال.</div>
  </div>
</section>

<section id="examples">
  <h2><span>05</span>أمثلة من التطبيقات</h2>
  <div class="grid">
    <div class="card"><h3>Chatbot خدمة العملاء</h3><p>يحتاج رقم الطلب المذكور في أول المحادثة. إذا حُذف من السياق سيسألك عنه مجدداً.</p></div>
    <div class="card"><h3>تحليل عقد طويل</h3><p>إذا لم يتسع العقد كاملاً فقد يغيب بند الفسخ، فتأتي الإجابة ناقصة.</p></div>
    <div class="card"><h3>مساعد برمجي</h3><p>إرسال الملف المتعلق بالخطأ ورسالة الخطأ أنفع من إرسال المشروع كله.</p></div>
    <div class="card"><h3>مساعد دراسي</h3><p>تحديد المادة والمستوى والمطلوب في السياق يغير مستوى الشرح ونوع الأمثلة.</p></div>
  </div>
</section>

<section id="problems">
  <h2><span>06</span>تحديات وحلول</h2>
  <div class="card scroll">
    <table>
      <tr><th>المشكلة</th><th>مثال</th><th>الحل</th></tr>
      <tr><td>امتلاء النافذة</td><td>محادثة طويلة تفقد شرطاً ذُكر في أولها</td><td>تلخيص دوري، أو محادثة جديدة بملخص للمهم</td></tr>
      <tr><td>مستندات أكبر من النافذة</td><td>أرشيف أحكام قضائية كامل</td><td><b>Chunking</b> و <b>RAG</b>: استرجاع المقاطع المتعلقة بالسؤال فقط</td></tr>
      <tr><td><b>Lost in the Middle</b></td><td>معلومة وسط نص طويل لا يُنتبه لها</td><td>وضع المهم في البداية أو النهاية وتنظيم النص بعناوين</td></tr>
      <tr><td>سياق ناقص أو غامض</td><td>«لخصه» دون إرفاق شيء</td><td>ذكر المطلوب والمصدر والشكل المراد</td></tr>
      <tr><td><b>Hallucination</b></td><td>اختلاق رقم مادة قانونية</td><td>تزويد النص الأصلي، وطلب التصريح بعدم المعرفة، ثم التحقق</td></tr>
      <tr><td>تكلفة مرتفعة</td><td>إعادة إرسال ملف ضخم مع كل سؤال</td><td>تقليل الحشو، و <b>Prompt Caching</b> عند توفره</td></tr>
    </table>
  </div>
</section>

<section id="lab">
  <h2><span>07</span>المختبر العملي التفاعلي</h2>
  <p>هذه محاكاة تعليمية تعمل داخل متصفحك، ولا تتصل بأي نموذج ذكاء اصطناعي. أعداد الـ Tokens فيها <b>تقريبية</b>.</p>

  <div class="card">
    <h3>Lab 1 — Tokenization Lab</h3>
    <span class="badge">تقسيم تقريبي وليس Tokenizer حقيقياً</span>
    <label for="tokIn">اكتب نصاً بالعربية أو الإنجليزية</label>
    <textarea id="tokIn" rows="3" maxlength="2000">مرحباً! Tokenization is unbelievably useful in 2026.</textarea>
    <div class="stats">
      <div class="stat"><b id="sChars">0</b>Characters (حساب فعلي)</div>
      <div class="stat"><b id="sWords">0</b>Words (حساب فعلي)</div>
      <div class="stat"><b id="sToks">0</b>Tokens (تقريبي)</div>
    </div>
    <div class="tokens" id="tokOut"></div>
    <p><small>الرمز ␣ يعني مسافة قبل القطعة. الأرقام تحت القطع هي IDs مُحاكاة، لكن القطعة نفسها تأخذ الرقم نفسه دائماً.</small></p>
    <h3>BPE خطوة بخطوة</h3>
    <span class="badge real">خوارزمية دمج فعلية مطبقة على نصك فقط</span>
    <label for="bpeIn">نص التدريب (كرر كلمات متشابهة)</label>
    <input type="text" id="bpeIn" maxlength="300" value="low lower lowest new newer newest">
    <div class="row"><button class="main" id="bpeStep">ادمج الزوج الأكثر تكراراً</button><button id="bpeReset">إعادة</button></div>
    <div class="result" id="bpeInfo"></div>
    <div class="tokens" id="bpeOut"></div>
  </div>

  <div class="card">
    <h3>Lab 2 — Context Window Simulator و Overflow</h3>
    <span class="badge">محاكاة: الأحجام صغيرة عمداً لتظهر النتيجة</span>
    <p>أضف رسائل، وصغّر النافذة، وراقب ما يخرج منها، ثم اسأل لترى أثر ذلك.</p>
    <label for="winSize">حجم Context Window: <b id="winVal"></b> Token</label>
    <input type="range" id="winSize" min="40" max="300" value="100">
    <label for="outRes">المساحة المحجوزة للإجابة (Output): <b id="outVal"></b> Token</label>
    <input type="range" id="outRes" min="0" max="80" value="30">
    <label for="strategy">ماذا يفعل التطبيق عند الامتلاء؟</label>
    <select id="strategy">
      <option value="drop">حذف أقدم الرسائل (مع إبقاء System Prompt)</option>
      <option value="summary">تلخيص مبسط: إبقاء بداية كل رسالة قديمة</option>
      <option value="reject">رفض الطلب</option>
    </select>
    <label for="newMsg">رسالة جديدة</label>
    <input type="text" id="newMsg" maxlength="300" placeholder="مثال: موعد المناقشة يوم الأحد">
    <div class="row"><button class="main" id="addMsg">أضف إلى السياق</button><button id="loadDemo">حمّل سيناريو الطالبة ليلى</button><button id="clearMsg">تفريغ</button></div>
    <div class="bar" id="bar"><i class="b-sys"></i><i class="b-msg"></i><i class="b-out"></i></div>
    <p><small>🟪 System Prompt · 🟦 الرسائل · 🟨 المحجوز للإجابة</small></p>
    <div class="stats">
      <div class="stat"><b id="used">0</b>المستخدم</div>
      <div class="stat"><b id="free">0</b>المتبقي</div>
      <div class="stat"><b id="lost">0</b>رسائل تأثرت</div>
    </div>
    <div class="result" id="winStatus" aria-live="polite"></div>
    <div id="msgs"></div>
    <label for="probe">اختبر الرؤية: اكتب كلمة وتحقق هل ما زالت داخل السياق</label>
    <input type="text" id="probe" maxlength="50" value="ليلى">
    <div class="result" id="probeOut"></div>
  </div>

  <div class="card">
    <h3>Lab 3 — Context Comparison</h3>
    <span class="badge">إجابات متوقعة مكتوبة مسبقاً لغرض الشرح</span>
    <p>السؤال ثابت: <b>«ما أفضل طريقة لأحضّر نفسي غداً؟»</b></p>
    <div class="row" id="cmpBtns"></div>
    <div class="result" id="cmpOut"></div>
    <label for="myCtx">جرّب سياقك الخاص</label>
    <textarea id="myCtx" rows="3" maxlength="1000">لدي غداً مناقشة بحث. البحث عن Context Window. مدة العرض عشر دقائق.</textarea>
    <label for="myQ">سؤالك</label>
    <input type="text" id="myQ" maxlength="200" value="كم مدة العرض؟">
    <div class="result" id="myOut"></div>
  </div>

  <div class="card">
    <h3>Lab 4 — التجربة الشاملة</h3>
    <span class="badge">محاكاة تجمع المفاهيم الثلاثة</span>
    <p><b>السيناريو:</b> مساعد ذكي يجيب عن سؤال حول عقد إيجار. نفّذ الخطوات بالترتيب.</p>
    <h3>1) جهّز السياق</h3>
    <label for="xSys">System Prompt</label>
    <input type="text" id="xSys" maxlength="200" value="أجب من نص العقد فقط.">
    <label for="xDoc">المستند (كل جملة تنتهي بنقطة)</label>
    <textarea id="xDoc" rows="6" maxlength="3000">مدة الإيجار سنة واحدة تبدأ في أول كانون الثاني. يدفع المستأجر الأجرة في اليوم الخامس من كل شهر. يتحمل المستأجر فواتير الماء والكهرباء. يتحمل المؤجر الإصلاحات الأساسية في البناء. لا يجوز التأجير من الباطن دون موافقة خطية. يحق لأي طرف إنهاء العقد بإشعار مدته شهران.</textarea>
    <label for="xQ">السؤال</label>
    <input type="text" id="xQ" maxlength="200" value="ما مدة الإشعار لإنهاء العقد؟">
    <h3>2) حدد النافذة</h3>
    <label for="xWin">Context Window: <b id="xWinVal"></b> Token</label>
    <input type="range" id="xWin" min="40" max="300" value="90">
    <label for="xOut">المحجوز للإجابة: <b id="xOutVal"></b> Token</label>
    <input type="range" id="xOut" min="10" max="60" value="20">
    <label for="xCut">ما الذي يُقتطع من المستند إذا لم يتسع؟</label>
    <select id="xCut"><option value="end">نهايته</option><option value="start">بدايته</option><option value="rag">استرجاع الجمل المتعلقة بالسؤال (RAG مبسط)</option></select>
    <div class="row"><button class="main" id="xRun">3) شغّل التجربة</button></div>
    <div id="xResult" aria-live="polite"></div>
  </div>
</section>

<section id="quiz">
  <h2><span>08</span>اختبر معرفتك</h2>
<!--PHP-FORM-->
  <div class="card">
    <form method="post" autocomplete="off">
      <input type="hidden" name="csrf" value="<?= e($_SESSION['csrf']) ?>">
      <label for="name">اسمك (اختياري، يحفظ في Session ويعرض بأمان)</label>
      <input type="text" id="name" name="name" maxlength="40" value="<?= e($_SESSION['name'] ?? '') ?>">
      <div class="row"><button type="submit">حفظ الاسم</button></div>
    </form>
    <?php if (!empty($_SESSION['name'])): ?><p>أهلاً <b id="who"><?= e($_SESSION['name']) ?></b> 👋</p><?php endif; ?>
  </div>
<!--/PHP-FORM-->
  <div class="card">
    <p id="qCount"></p>
    <h3 id="qText"></h3>
    <div id="qOpts"></div>
    <div class="result" id="qFeed" aria-live="polite" hidden></div>
    <div class="row"><button class="main" id="qNext" hidden>التالي</button><button id="qRestart" hidden>أعد الاختبار</button></div>
  </div>
</section>

<section>
  <h2>المراجع</h2>
  <div class="card" dir="ltr">
    <ul>
      <li>Sennrich, Haddow &amp; Birch (2016). Neural Machine Translation of Rare Words with Subword Units. ACL.</li>
      <li>Kudo &amp; Richardson (2018). SentencePiece: A simple and language independent subword tokenizer and detokenizer for Neural Text Processing. EMNLP.</li>
      <li>Vaswani et al. (2017). Attention Is All You Need. NeurIPS.</li>
      <li>Liu et al. (2024). Lost in the Middle: How Language Models Use Long Contexts. TACL.</li>
    </ul>
  </div>
</section>
</main>
<footer>مشروع تعليمي: التطبيق العملي لبحث Token · Context · Context Window</footer>

<script nonce="<?= $nonce ?>">
"use strict";
/* حماية XSS في المتصفح: كل نص من المستخدم يُعرض بـ textContent ولا نستخدم innerHTML أبداً */
const $ = id => document.getElementById(id);
function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }

/* ===== Tokenizer تقريبي ===== */
function tokenize(text) {
  const out = [];
  const parts = text.match(/\s*[\p{Script=Arabic}\p{M}]+|\s*[A-Za-z]+|\s*\d{1,3}|\s*[^\s]|\s+/gu) || [];
  for (const part of parts) {
    const space = /^\s/.test(part) && part.trim() ? "␣" : "";
    let word = part.trim();
    if (!word) { out.push("␣"); continue; }
    const pieces = [];
    if (word.length > 4 && word.startsWith("ال")) { pieces.push("ال"); word = word.slice(2); }
    const chars = Array.from(word);
    if (chars.length <= 5) pieces.push(word);
    else for (let i = 0; i < chars.length; i += 4) pieces.push(chars.slice(i, i + 4).join(""));
    pieces[0] = space + pieces[0];
    out.push(...pieces);
  }
  return out;
}
const count = t => tokenize(t).length;
function fakeId(s) { let h = 7; for (const c of s) h = (h * 31 + c.codePointAt(0)) % 50000; return h; }

/* ===== Lab 1 ===== */
function renderTokens() {
  const text = $("tokIn").value, toks = tokenize(text);
  $("sChars").textContent = Array.from(text).length;
  $("sWords").textContent = text.trim() ? text.trim().split(/\s+/).length : 0;
  $("sToks").textContent = toks.length;
  $("tokOut").replaceChildren(...toks.map(t => { const s = el("span", t, "tok"); s.append(el("small", fakeId(t))); return s; }));
}
$("tokIn").addEventListener("input", renderTokens);

/* ===== BPE ===== */
let bpeWords = [];
function bpeDraw(msg) {
  $("bpeInfo").textContent = msg;
  $("bpeOut").replaceChildren(...bpeWords.flat().map(t => el("span", t, "tok")));
}
function bpeReset() {
  bpeWords = $("bpeIn").value.trim().split(/\s+/).filter(Boolean).map(w => ["▁", ...Array.from(w)]);
  bpeDraw("البداية: كل حرف وحدة مستقلة، و ▁ تعني بداية كلمة. عدد الوحدات: " + bpeWords.flat().length);
}
function bpeStep() {
  const pairs = new Map();
  for (const w of bpeWords) for (let i = 0; i < w.length - 1; i++) {
    const key = JSON.stringify([w[i], w[i + 1]]);
    pairs.set(key, (pairs.get(key) || 0) + 1);
  }
  const best = [...pairs].sort((a, b) => b[1] - a[1])[0];
  if (!best || best[1] < 2) return bpeDraw("لا يوجد زوج متكرر مرتين أو أكثر. انتهى الدمج.");
  const [a, b] = JSON.parse(best[0]);
  for (const w of bpeWords) for (let i = 0; i < w.length - 1; i++) if (w[i] === a && w[i + 1] === b) w.splice(i, 2, a + b);
  bpeDraw(`دمجنا «${a}» + «${b}» (تكرر ${best[1]} مرات). عدد الوحدات الآن: ${bpeWords.flat().length}`);
}
$("bpeStep").onclick = bpeStep;
$("bpeReset").onclick = bpeReset;
$("bpeIn").addEventListener("input", bpeReset);

/* ===== Lab 2: محاكي النافذة ===== */
const SYSTEM = "أنت مساعد دراسي يجيب باختصار.";
const DEMO = [
  "اسمي ليلى وأنا طالبة برمجة.",
  "موضوع بحثي هو Token & Context Window للبرمجيات.",
  "موعد تسليم البحث يوم الخميس القادم.",
  "المطلوب عشر صفحات مع مراجع أكاديمية.",
  "اشرحي لي الفرق بين Token و Context Window.",
  "أعطني أمثلة على برمجيات مفتوحة المصدر وتراخيصها المشهورة."
];
let messages = DEMO.slice(0, 3);
function fit() {
  const size = +$("winSize").value, out = +$("outRes").value, mode = $("strategy").value;
  const sys = count(SYSTEM), room = size - out - sys;
  const items = messages.map(text => ({ text, seen: text, tokens: count(text), state: "full" }));
  let total = items.reduce((s, m) => s + m.tokens, 0);
  const over = total > room;
  if (over && mode === "summary") for (const m of items) {        // تلخيص: أول 3 كلمات من الأقدم
    if (total <= room) break;
    const short = m.text.split(/\s+/).slice(0, 3).join(" ") + " …";
    if (count(short) < m.tokens) { total += count(short) - m.tokens; m.seen = short; m.tokens = count(short); m.state = "short"; }
  }
  if (mode !== "reject") for (const m of items) {                 // حذف الأقدم حتى يتسع الباقي
    if (total <= room) break;
    total -= m.tokens; m.state = "out"; m.seen = "";
  }
  const rejected = mode === "reject" && over;
  return { size, out, sys, items, total, over, rejected };
}
function renderWindow() {
  const r = fit();
  $("winVal").textContent = r.size; $("outVal").textContent = r.out;
  const used = r.sys + r.total + r.out;
  const widths = [r.sys, r.total, r.out];
  const scale = Math.max(r.size, used);
  [...$("bar").children].forEach((n, i) => n.style.width = (widths[i] / scale * 100) + "%");
  $("used").textContent = used;
  $("free").textContent = Math.max(0, r.size - used);
  const affected = r.items.filter(m => m.state !== "full").length;
  $("lost").textContent = affected;
  const status = $("winStatus");
  status.className = "result " + (r.rejected || affected || used > r.size ? "wrong" : "good");
  status.textContent = r.rejected ? `⛔ رُفض الطلب: المطلوب ${used} Token والنافذة ${r.size}. لن تصدر أي إجابة.`
    : used > r.size ? "⛔ النافذة أصغر من System Prompt مع المساحة المحجوزة. كبّر النافذة."
    : affected ? `⚠️ Context Overflow: تأثرت ${affected} رسالة، والنموذج لا يرى الأجزاء المحذوفة.`
    : "✅ كل المحتوى داخل النافذة.";
  $("msgs").replaceChildren(...r.items.map((m, i) => {
    const box = el("div", m.state === "short" ? m.seen : m.text, "msg" + (m.state === "out" ? " out" : ""));
    const label = { full: "داخل السياق", short: "مُلخصة", out: "خارج السياق" }[m.state];
    box.append(el("small", `رسالة ${i + 1} · ${m.tokens} Token · ${label}`));
    return box;
  }));
  const word = $("probe").value.trim(), probe = $("probeOut");
  const visible = !r.rejected && (SYSTEM + " " + r.items.map(m => m.seen).join(" ")).includes(word);
  probe.className = "result " + (word && visible ? "good" : "wrong");
  probe.textContent = !word ? "اكتب كلمة للبحث عنها."
    : visible ? `«${word}» موجودة في السياق، فيستطيع النموذج الاعتماد عليها.`
    : messages.some(m => m.includes(word)) ? `«${word}» ذُكرت في المحادثة لكنها لم تعد تصل إلى النموذج. قد يقول إنه لا يعرف، أو يخمن.`
    : `«${word}» لم تُذكر في المحادثة أصلاً.`;
}
function addMessage() {
  const v = $("newMsg").value.trim();
  if (!v || messages.length >= 30) return;
  messages.push(v); $("newMsg").value = ""; renderWindow();
}
$("addMsg").onclick = addMessage;
$("newMsg").addEventListener("keydown", e => { if (e.key === "Enter") addMessage(); });
$("loadDemo").onclick = () => { messages = [...DEMO]; renderWindow(); };
$("clearMsg").onclick = () => { messages = []; renderWindow(); };
["winSize", "outRes", "strategy", "probe"].forEach(id => $(id).addEventListener("input", renderWindow));

/* ===== Lab 3: مقارنة السياقات ===== */
const CASES = [
  ["بلا سياق", "", "تحضّر لماذا؟ امتحان، مقابلة، رحلة؟ (أو نصائح عامة: نم جيداً ورتب وقتك).", "لا توجد معلومة تحدد المقصود، فيطلب توضيحاً أو يعمم."],
  ["امتحان", "غداً امتحان قانون تجاري، ولم أراجع فصل الشركات بعد.", "ابدأ بفصل الشركات، ثم حل أسئلة سابقة، ونم مبكراً.", "السياق حدد الحدث ونقطة الضعف."],
  ["مقابلة عمل", "غداً مقابلة عمل لوظيفة باحث قانوني، وأنا متوتر.", "اقرأ عن الجهة، وحضّر مثالين من أبحاثك، وتدرّب على التعريف بنفسك.", "تغيرت كلمة «التحضير» كلياً بتغير الهدف."],
  ["رحلة جبلية", "غداً رحلة مشي في الجبل والطقس بارد.", "جهّز حذاءً مناسباً وطبقات دافئة وماءً، وأخبر أحداً بمسارك.", "السؤال نفسه، لكن السياق نقله إلى مجال آخر."]
];
CASES.forEach(([name, ctx, answer, why]) => {
  const b = el("button", name);
  b.onclick = () => $("cmpOut").textContent = `السياق: ${ctx || "لا يوجد"}\nTokens تقريبية للسياق: ${count(ctx)}\n\nالإجابة المتوقعة: ${answer}\n\nسبب الاختلاف: ${why}`;
  $("cmpBtns").append(b);
});
$("cmpBtns").firstChild.click();

/* مطابقة كلمات بسيطة: ليست فهماً للمعنى */
const STOP = new Set(["ما", "من", "في", "على", "عن", "هل", "هو", "هي", "كم", "متى", "أين", "كيف", "إلى", "the", "is", "what", "a", "of"]);
const words = t => (t.toLowerCase().match(/[\p{L}\p{N}]+/gu) || []).filter(w => !STOP.has(w)).map(w => w.replace(/^(وال|بال|لل|ال)/, ""));
const sentences = t => t.split(/[.!؟?\n]+/).map(s => s.trim()).filter(Boolean);
const score = (s, q) => { const set = new Set(words(s)); return words(q).filter(w => set.has(w)).length; };
function best(list, q) { const top = [...list].sort((a, b) => score(b, q) - score(a, q))[0]; return top && score(top, q) ? top : null; }
function renderMine() {
  const ctx = $("myCtx").value, q = $("myQ").value, hit = best(sentences(ctx), q);
  $("myOut").textContent = `Input Tokens تقريبية: ${count(ctx) + count(q)}\n` +
    (hit ? `أقرب جملة في سياقك للسؤال: «${hit}»` : "لم نجد في سياقك كلمات مطابقة للسؤال: قد يخمن النموذج أو يطلب توضيحاً.") +
    "\n(بحث بمطابقة الكلمات، وليس إجابة من نموذج.)";
}
["myCtx", "myQ"].forEach(id => $(id).addEventListener("input", renderMine));

/* ===== Lab 4: التجربة الشاملة ===== */
function runExperiment() {
  const sys = $("xSys").value, q = $("xQ").value, mode = $("xCut").value;
  const all = sentences($("xDoc").value).map((text, i) => ({ text, i, tokens: count(text + ".") }));
  const size = +$("xWin").value, out = +$("xOut").value;
  const budget = size - out - count(sys) - count(q);
  let order = [...all];
  if (mode === "start") order.reverse();
  if (mode === "rag") order = order.filter(s => score(s.text, q)).sort((a, b) => score(b.text, q) - score(a.text, q));
  const kept = new Set(); let used = 0;
  for (const s of order) { if (used + s.tokens > budget) break; used += s.tokens; kept.add(s.i); }
  const target = best(all.map(s => s.text), q);
  const found = all.some(s => kept.has(s.i) && s.text === target);
  const box = $("xResult");
  box.replaceChildren(
    el("h3", "النتائج: Tokenization"),
    el("p", `System: ${count(sys)} · المستند: ${all.reduce((a, s) => a + s.tokens, 0)} · السؤال: ${count(q)} (Tokens تقريبية)`),
    el("h3", "Context Window"),
    el("p", `المتاح للمستند = ${size} − ${out} (الإجابة) − ${count(sys)} (System) − ${count(q)} (السؤال) = ${budget}. دخل منه ${used} Token.`),
    ...all.map(s => el("div", s.text, "msg" + (kept.has(s.i) ? "" : " out"))),
    el("div", budget < 0 ? "⛔ النافذة لا تتسع حتى للتعليمات والسؤال."
      : !target ? "لا توجد في المستند جملة تطابق كلمات السؤال. الإجابة السليمة: «العقد لا يذكر ذلك»."
      : found ? `✅ الجملة المطابقة للسؤال داخل السياق:\n«${target}»`
      : `❌ الجملة المطابقة للسؤال لم تدخل السياق:\n«${target}»\nالنموذج لا يراها، فقد يقول إنه لا يعرف أو يخمن.`, "result " + (found ? "good" : "wrong")),
    el("div", "التفسير: النص قيس بالـ Tokens، ثم دخل منه إلى Context ما تسمح به Context Window. جرّب تغيير الحجم أو طريقة الاقتطاع وقارن.\n(المطابقة هنا بالكلمات، أما النماذج الحقيقية فتفهم المعنى بدرجة أكبر.)", "result")
  );
}
$("xRun").onclick = runExperiment;
function labels() { $("xWinVal").textContent = $("xWin").value; $("xOutVal").textContent = $("xOut").value; }
["xSys", "xDoc", "xQ", "xWin", "xOut", "xCut"].forEach(id => $(id).addEventListener("input", () => { labels(); if ($("xResult").childElementCount) runExperiment(); }));

/* ===== الاختبار: [السؤال، الإجابة الصحيحة أولاً ثم الخاطئة، السبب] — عدّلها كما تشاء ===== */
const QUIZ = [
["ما هو Token؟", ["وحدة نصية يعالجها النموذج، قد تكون جزءاً من كلمة", "كلمة كاملة دائماً", "حرف واحد دائماً", "جملة كاملة"], "حجم القطعة يحدده الـ Tokenizer."],
["ما وظيفة Tokenization؟", ["تقسيم النص إلى Tokens", "ترجمة النص", "تصحيح الإملاء", "حفظ المحادثة"], "هي الخطوة الأولى قبل تحويل النص إلى أرقام."],
["ما هو Token ID؟", ["رقم موقع الـ Token في الـ Vocabulary", "عدد أحرف الـ Token", "ترتيب المستخدم", "سعر الـ Token"], "الرقم يشير إلى القطعة، ثم يتحول إلى Embedding."],
["ماذا يفعل BPE أثناء التدريب؟", ["يدمج الأزواج المتجاورة الأكثر تكراراً", "يحذف الكلمات النادرة", "يفصل عند المسافات فقط", "يرتب الكلمات أبجدياً"], "الدمج المتكرر يبني وحدات فرعية شائعة."],
["أي وصف يخص SentencePiece؟", ["يعمل على النص الخام ويعامل المسافة كرمز", "قاعدة بيانات للجمل", "نموذج لتوليد الصور", "يحتاج دائماً إلى فصل الكلمات مسبقاً"], "يدعم BPE و Unigram ويستخدم الرمز ▁."],
["ما المقصود بـ Context؟", ["كل ما يراه النموذج أثناء توليد الإجابة", "بيانات التدريب كلها", "السؤال الأخير فقط دائماً", "سرعة الاتصال"], "يشمل التعليمات والمحادثة والملفات والسؤال."],
["ما الفرق بين Memory و Context؟", ["Memory تخزين خارج النموذج، وما يُسترجع منها يُضاف إلى Context", "لا فرق بينهما", "Memory هي أوزان النموذج فقط", "Context يبقى للأبد"], "النموذج لا يرى المخزن إلا إذا دخل السياق."],
["ما هي Context Window؟", ["الحد الأقصى من Tokens في الطلب الواحد", "نافذة الدردشة على الشاشة", "عدد المستخدمين", "مدة الجلسة"], "هي سعة، وتقاس بالـ Tokens."],
["ماذا قد يحدث عند تجاوز النافذة؟", ["رفض الطلب أو حذف محتوى أو تلخيصه بحسب التطبيق", "تكبر النافذة تلقائياً دائماً", "يتدرب النموذج من جديد", "لا شيء أبداً"], "السلوك يحدده النظام المستخدم."],
["أي مما يلي يعد من Output Tokens؟", ["الإجابة التي يولدها النموذج", "الملف المرفق", "سؤال المستخدم", "System Prompt"], "الثلاثة الأخرى Input Tokens."],
["مقارنة Word بـ Token:", ["الكلمة الواحدة قد تتكون من عدة Tokens", "هما متساويان دائماً", "الـ Token أكبر دائماً", "Word تقاس بالـ Bytes فقط"], "خاصة الكلمات الطويلة أو النادرة."],
["ما فائدة RAG؟", ["استرجاع المقاطع المتعلقة بالسؤال وإضافتها للسياق", "تكبير Context Window نفسها", "حذف System Prompt", "تشفير المحادثة"], "يوفر المساحة ويركز على المهم."],
["ماذا تعني Lost in the Middle؟", ["ضعف الاستفادة من معلومات وسط سياق طويل", "حذف منتصف الملف دائماً", "انقطاع الإنترنت", "ضياع Token ID"], "لذا يفيد تنظيم السياق ووضع المهم في طرفيه."],
["ما أثر إضافة معلومات كثيرة غير مهمة؟", ["تزيد التكلفة والزمن وقد تشوش الإجابة", "تحسن الجودة دائماً", "تقلل التكلفة", "لا أثر لها"], "الملاءمة أهم من الكمية."],
["نافذة 1000 Token، والمدخلات 850. كم يبقى للإجابة على الأكثر إذا تشاركا النافذة؟", ["150", "1000", "850", "1850"], "1000 − 850 = 150."]
];
let order = [], index = 0, points = 0;
const shuffle = a => { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
function startQuiz() { order = shuffle([...QUIZ]); index = 0; points = 0; showQuestion(); }
function showQuestion() {
  const [q, opts, why] = order[index];
  $("qCount").textContent = `السؤال ${index + 1} من ${order.length} · النقاط: ${points}`;
  $("qText").textContent = q;
  $("qFeed").hidden = true; $("qNext").hidden = true; $("qRestart").hidden = true;
  $("qOpts").replaceChildren(...shuffle([...opts]).map(o => {
    const b = el("button", o, "opt");
    b.onclick = () => {
      const right = o === opts[0];
      if (right) points++;
      for (const x of $("qOpts").children) { x.disabled = true; if (x.textContent === opts[0]) x.classList.add("good"); }
      if (!right) b.classList.add("wrong");
      $("qFeed").hidden = false;
      $("qFeed").className = "result " + (right ? "good" : "wrong");
      $("qFeed").textContent = (right ? "إجابة صحيحة. " : `إجابة خاطئة. الصحيحة: ${opts[0]}\n`) + why;
      $("qCount").textContent = `السؤال ${index + 1} من ${order.length} · النقاط: ${points}`;
      $("qNext").textContent = index === order.length - 1 ? "عرض النتيجة" : "التالي";
      $("qNext").hidden = false;
    };
    return b;
  }));
}
$("qNext").onclick = () => {
  if (++index < order.length) return showQuestion();
  const pct = Math.round(points / order.length * 100), who = $("who");
  $("qCount").textContent = "انتهى الاختبار";
  $("qText").textContent = `${who ? who.textContent + "، " : ""}نتيجتك ${points} من ${order.length} (${pct}%)`;
  $("qOpts").replaceChildren(el("p", pct >= 80 ? "ممتاز! فهمك متين." : pct >= 60 ? "جيد. راجع ما أخطأت فيه." : "أعد قراءة الأقسام وجرّب المختبر ثم حاول ثانية."));
  $("qFeed").hidden = true; $("qNext").hidden = true; $("qRestart").hidden = false;
};
$("qRestart").onclick = startQuiz;

/* ===== شريط التقدم وتمييز القسم الحالي ===== */
addEventListener("scroll", () => {
  const max = document.documentElement.scrollHeight - innerHeight;
  $("progress").value = max ? scrollY / max * 100 : 0;
  let current = "intro";
  for (const a of document.querySelectorAll("nav a")) { const t = $(a.hash.slice(1)); if (t.getBoundingClientRect().top < 140) current = t.id; }
  for (const a of document.querySelectorAll("nav a")) a.classList.toggle("on", a.hash === "#" + current);
}, { passive: true });

/* التشغيل الأول */
renderTokens(); bpeReset(); renderWindow(); renderMine(); labels(); startQuiz();
</script>
</body>
</html>
