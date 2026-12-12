# Mini SIEM

يستقبل لوجز لينكس (syslog) وويندوز (Security log)، يوحّدها، يخزنها في SQLite، يطبّق قواعد ربط، ويعرض التنبيهات على داشبورد لحظي.

## الشجرة
```
requirements.txt
app/       config.py db.py parsers.py ingest.py correlation.py main.py static/
agent/     windows_agent.ps1
tools/     syslog_sender.py simulate.py
tests/     test_core.py
```

## 1. التشغيل (PowerShell)
فك الضغط جوه `D:\SIEM` ثم:
```powershell
cd D:\SIEM
.venv\Scripts\activate
pip install -r requirements.txt
python -m unittest discover tests -v
$env:SIEM_API_KEY = "ضع-مفتاح-من-عندك"
python -m app.main
```
افتح http://127.0.0.1:8000 وسيب النافذة دي شغالة.

## 2. المحاكاة (نافذة PowerShell تانية)
```powershell
cd D:\SIEM
.venv\Scripts\activate
$env:SIEM_API_KEY = "نفس-المفتاح"
python tools/simulate.py
```
المفروض كل سيناريو يطلع PASS، ويتكتب ملف `report.md` تستخدمه في التقرير.

## 3. ربط Ubuntu (WSL)
جوه نافذة Ubuntu، سطر سطر:
```bash
HOSTIP=$(ip route show default | awk '{print $3}')
echo "*.* @@$HOSTIP:514" | sudo tee /etc/rsyslog.d/60-siem.conf
sudo service rsyslog restart
logger -p auth.info -t sshd "Failed password for root from 10.0.0.5 port 22 ssh2"
```
لازم الحدث يظهر في الداشبورد. لو ماظهرش:
- اتأكد إن السيرفر كاتب `Syslog listening on 0.0.0.0:514`.
- عنوان ويندوز ممكن يتغير بعد الريستارت، فأعد أول 3 أوامر.
- ممكن يكون Hyper-V firewall مانع الاتصال من WSL.

## 4. وكيل ويندوز (PowerShell كـ Administrator)
```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
cd D:\SIEM
powershell -ExecutionPolicy Bypass -File .\agent\windows_agent.ps1 -ApiKey "نفس-المفتاح"
```
للتجربة: اقفل الشاشة واكتب باسورد غلط 5 مرات خلال دقيقة (خلي بالك من سياسة قفل الحساب).

## ربط pfSense
1. على ويندوز اكتب `ipconfig` وخد عنوان IPv4 بتاع الشبكة الواصلة بـ pfSense (مش `vEthernet (WSL)`).
2. في pfSense: **Status > System Logs > Settings**.
3. فعّل **Send log messages to remote syslog server**.
4. في **Remote Log Servers** اكتب `IP-اللابتوب:514`.
5. في **Remote Syslog Contents** اختار **Firewall Events** و **General Authentication Events** و **System Events**، ثم **Save**.

pfSense بيبعت syslog بـ UDP من غير تشفير، فاستخدمه في شبكة المعمل فقط.

## سبب الـ Block
عمود **Reason** بيوضح القاعدة اللي رفضت أو سمحت بالاتصال، والبورت المستهدف.
لو ظهر "قاعدة رقم ... (لسه مالهاش اسم)"، سمّيها مرة واحدة:
```powershell
python tools/name_rule.py 1234567890 "منع فحص البورتات"
```
وبعدين اعمل Refresh للداشبورد. الأسماء بتتحفظ في `firewall_rules.json`.

## قواعد الكشف
| القاعدة | الشرط | الشدة |
|---|---|---|
| R-001 | 5 محاولات دخول فاشلة في 60 ثانية | MAJOR |
| R-002 | دخول ناجح بعد R-001 خلال 120 ثانية | CRITICAL |
| R-003 | استخدام صلاحيات عليا بعد R-002 خلال 5 دقايق | CRITICAL |
| R-004 | نفس الـ IP يفشل على 4 حسابات في دقيقتين | MAJOR |
| R-005 | حساب جديد يتضاف لمجموعة الأدمن | MAJOR |
| R-006 | sudo فاشل ثم ناجح | MEDIUM |
| R-007 | مسح سجل الأمان | CRITICAL |
| R-008 | 10 طلبات ويب 4xx في دقيقة | MEDIUM |
| R-009 | IP في القايمة السوداء | MAJOR |
| R-010 | نمط هجوم ويب (path traversal / SQLi / XSS) | MAJOR |
| R-011 | نفس الـ IP يترفض في الفايروول على 10 بورتات مختلفة في دقيقة | MAJOR |
| R-012 | دخول ناجح خارج ساعات العمل (08:00–18:00 بالتوقيت المحلي) | MEDIUM |
| R-013 | 200 حدث أو أكتر من جهاز واحد في 60 ثانية (Log flood) | LOW |

مستويات الشدة: CRITICAL > MAJOR > MEDIUM > LOW (MAJOR هو اسمنا للـ HIGH).
ساعات العمل بتتغير من `SIEM_WORK_START` و`SIEM_WORK_END`، والتوقيت من `SIEM_LOCAL_TZ` (مثلاً `Africa/Cairo`، والافتراضي توقيت الجهاز).

### مطابقة الأرقام مع خطة المشروع (PDF)
| قاعدة الخطة | قاعدتنا | ملاحظة |
|---|---|---|
| R-001 Brute-force | R-001 | نفسها |
| R-002 تخمين ثم رفع صلاحيات (CRITICAL) | **R-003** | بتتطلب R-002 عندنا الأول (دخول ناجح بعد التخمين) |
| R-003 دخول ناجح بعد فشل متكرر | **R-002** | CRITICAL عندنا بدل HIGH |
| R-004 دخول خارج ساعات العمل | **R-012** | |
| R-005 Log flood | **R-013** | |
| غير موجودة في الخطة | R-004 تخمين على حسابات كتير، R-005 أدمن جديد، R-006 sudo، R-007 مسح السجل، R-008 مسح ويب، R-009 IP محظور، R-010 هجوم ويب، R-011 Port scan | إضافات |

## تشغيل من غير إنترنت (Chart.js محلي)
مرة واحدة وإنت متصل بالنت:
```powershell
python tools/get_chartjs.py
```
الداشبورد بيستخدم النسخة المحلية `app/static/vendor/chart.umd.js` الأول، ولو مش موجودة بيحمّلها من النت.

## حذف الأحداث القديمة
الأحداث الأقدم من 7 أيام بتتمسح تلقائيًا كل ساعة (التنبيهات بتفضل). غيّر المدة بـ `SIEM_RETENTION_DAYS` (0 = ما تمسحش).

## تشغيل الـ Agent كل فترة (Task Scheduler)
الـ Agent بيشتغل في حلقة مستمرة. لو عايزه يبدأ تلقائيًا: Task Scheduler ‹ Create Task ‹ General: Run with highest privileges ‹ Triggers: At log on ‹ Actions: `powershell.exe` بالـ Arguments:
`-ExecutionPolicy Bypass -WindowStyle Hidden -File "D:\SIEM\agent\windows_agent.ps1"`.

## عنوان الويندوز بيتغير في WSL
بعد أي restart ممكن يتغير الـ IP. شغّل في Ubuntu الأمر ده يحدّث الإعداد:
```bash
HOSTIP=$(ip route show default | awk '{print $3}'); echo "action(type=\"omfwd\" target=\"$HOSTIP\" port=\"514\" protocol=\"tcp\")" | sudo tee /etc/rsyslog.d/60-siem.conf; sudo service rsyslog restart
```

## اختبار سريع بدون سيرفر وبدون حقن أحداث
```powershell
python -m unittest discover tests -v      # 16 اختبار
python tools/simulate.py                  # يشغّل كل السيناريوهات ويكتب report.md (جدول النتائج)
```

## الإضافات المميزة
- لوجز nginx / Apache (access log بصيغة combined، باسم برنامج يبدأ بـ `nginx` أو `apache`).
- قايمة بيضا وسودا: `SIEM_ALLOWLIST` و `SIEM_BLOCKLIST` (عناوين مفصولة بفاصلة).
- تنبيه Telegram لأي CRITICAL: `SIEM_TELEGRAM_TOKEN` و `SIEM_TELEGRAM_CHAT_ID`.

## حدود المشروع (اكتبها في التقرير)
- syslog من غير تشفير ولا مصادقة، فأي جهاز يوصل لبورت 514 يقدر يبعت لوجز مزيفة. للمعمل فقط.
- الداشبورد من غير تسجيل دخول، عشان كده شغال على 127.0.0.1 فقط.
- حالة قواعد الربط في الذاكرة وبتتمسح مع إعادة التشغيل.
- وكيل ويندوز لو اتقفل مش بيبعت الأحداث اللي حصلت وهو مقفول.
