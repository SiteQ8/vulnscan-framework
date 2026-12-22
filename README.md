<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="VulnScan Framework">
  </picture>
</p>
<!-- /logo -->

# VulnScan Framework

A scanner in Python that goes through one web server in stages. It notes what the site shows about itself, looks for open ports, tests the pages and the forms, tries the sign-in, and writes one report with the findings and how to fix each of them.

![A report with made-up findings](media/report.png)

## Before you run it

**Use it only on systems you own or have written permission to test**, and on a test copy rather than the live system:

- It sends attack strings to every parameter and form it finds. None of them deletes or writes anything by itself, but one that lands inside an `UPDATE` can end the statement early, and then more rows change than the page meant to.
- It follows every link of the site and posts to its forms, so it can leave test records behind, and a link that deletes something is followed too.
- It tries up to eight default passwords on the sign-in form and five on basic authentication, which can lock an account.
- It does not wait between requests unless you tell it to, with `--rate-limit`.

To learn how it works, run it against a practice application on your own machine, such as DVWA.

## Run it

It needs Python 3.10 or later. `nslookup` and `whois` are used when they are installed.

```bash
git clone https://github.com/SiteQ8/vulnscan-framework.git
cd vulnscan-framework
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python main.py --target http://192.168.1.10 --rate-limit 0.5
```

Put the address of your own server in place of `192.168.1.10`. The report is saved in `reports/`. To have it as a command as well, run `.venv/bin/pip install .` and then `.venv/bin/vulnscan`.

```bash
# one stage
.venv/bin/python main.py --target http://192.168.1.10 --mode recon

# the ports you choose
.venv/bin/python main.py --target 192.168.1.10 --mode portscan --ports 22,80,443,8000-8100

# the web tests you choose, signed in, through a proxy that shows each request
.venv/bin/python main.py --target http://192.168.1.10 --mode web --modules sqli,xss \
  --cookies '{"session": "value"}' --proxy http://127.0.0.1:8080
```

## The stages

| Stage | Mode | What it does |
|---|---|---|
| What the site shows | `recon` | DNS records, WHOIS, seven security headers, the certificate, 19 technologies, 10 application firewalls, 47 common subdomains, 27 common paths and the email addresses on the home page |
| Open ports | `portscan` | Tries a TCP connection to each port, reads the banner and the version, and adds a note to 11 ports that are risky to expose |
| Web tests | `web` | Follows the links of the site, three levels deep and 200 addresses at most, then runs the tests below |
| Sign-in and sessions | `auth` | Looks at cookie flags, 15 usual addresses of admin and sign-in pages, default passwords, and the algorithm of JSON web tokens |
| Rules and model | `ml-predict` | Points to what usually goes wrong with what the first two stages saw, so on its own it has nothing to say |

`--mode full` runs all five and is the default. The report is an HTML page, and `--output` also takes `json`, `pdf` or `all`. DNS, WHOIS and email addresses are only in the JSON file.

## The web tests

All but the last run unless you name the ones you want with `--modules`.

| Test | Where it tries | What counts as a finding |
|---|---|---|
| `sqli` | Every parameter and form field | A database error in the page, or an answer that takes 4.5 seconds or more |
| `xss` | Every parameter and form field | The page prints the text it was sent without encoding it |
| `lfi` | Parameters with a name like file, path or page | Lines from a file of the server |
| `rce` | Parameters with a name like cmd, exec or ping | The output of a system command |
| `ssrf` | Parameters with a name like url, link or callback | Words that belong to an internal address |
| `xxe` | Every address, with a body in XML | Lines from a file of the server |
| `csrf` | Forms that post | No field that looks like a token |
| `redirect` | Parameters with a name like next, url or return | A redirect to the address it was given |
| `headers` | The home page | Any of six security headers is missing, or a header gives the software away |
| `idor` | Parameters that hold a number | Another page for a number close to it |

## The rules and the model

Seventeen rules written by hand always run. An exposed Redis, for example, points to access with no password. Their percentages were set by hand too: they put the list in order and measure nothing.

A model is used only when you train one on your own data, a random forest and gradient boosting whose answers are averaged. No model and no data come with the tool. This writes a CSV file that shows the columns:

```bash
.venv/bin/python -c \
  "from ml.predictor import VulnPredictor; VulnPredictor().generate_sample_dataset()"
```

Its 500 rows are random numbers, so a model trained on them knows nothing. With your own file, add `--train-data data/my_data.csv` to a full scan. The model is kept as a Python pickle, which can run code when it is opened, so never load one that someone else made.

## Options

`main.py --help` lists them all. `--cookies`, `--headers` and `--proxy` apply to the web tests only. `--config` reads a YAML file, and [config/default.yaml](config/default.yaml) says which options it can set.

## Read the findings with care

- `sqli` takes any slow page for an injection that waits.
- `sqli` and `ssrf` look for words such as SQLite and localhost, so a page that has them anyway is reported too.
- A page that answers with status 500 is not read, so a database error shown there is missed.
- An ordinary sign-in page at `/login` is reported as an exposed admin page.
- The score adds points and stops at 100. A site that only lacks the six headers already has 57.
- The notes on ports and the likely problems are pointers. Nothing was tested for them.
- One host at a time: a range such as `192.168.1.0/24` is read as its first address.
- The web and sign-in stages need the `http://` or `https://` in the target.
- `--mode report-only` writes an empty report, and nothing reads `--wordlist` yet.

## Work on it

```bash
.venv/bin/pip install pytest
.venv/bin/python -m pytest tests
```

The tests need no server. [CONTRIBUTING.md](CONTRIBUTING.md) says how to add a web test or a rule.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

VulnScan Framework is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). Every false finding that turns up in practice is written down with its cause on the page of the tool, and the reader of the book learns from these not to believe every line of a scan report. It adds:

- Ten tests of web pages, each with where it tries and what counts as a finding (chapter 9, Application Security and Open Banking)
- A risk score of 57 out of 100 for nothing but six missing headers, as a case of a number that misleads (chapter 20, Offensive Security and Assurance)
- What can be said about an exposed service before it is tested, and what it takes to be sure (chapter 20, Offensive Security and Assurance)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أداة بلغة بايثون تفحص خادم ويب واحدا على مراحل، من المنافذ إلى الصفحات ثم الدخول، وتكتب تقريرا فيه كل ملاحظة ودرجتها وطريقة إصلاحها.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

كل تنبيه كاذب يظهر عند التجربة يكتب في صفحة الأداة مع سببه، فيتعلم منه قارئ الكتاب ألا يصدق كل سطر في تقرير الفحص.

- درجة خطر تبلغ 57 من 100 لنقص ست ترويسات أمان وحدها، مثالا على رقم يضلل من لا يقرأ ما وراءه (الفصل 8، أمن الأنظمة ونقاط النهاية)
- ما يقال عن خدمة مكشوفة قبل اختبارها، وما يلزم للتأكد منه (الفصل 8، أمن الأنظمة ونقاط النهاية)
- عشرة اختبارات لصفحات الويب، ومع كل منها موضع تجربته وما يعد ثغرة (الفصل 9، أمن التطبيقات والتطوير الآمن)

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
