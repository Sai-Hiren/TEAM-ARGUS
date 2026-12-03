# Hi, I'm Sai 👋

<a href="https://github.com/Sai-Hiren">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=22&duration=3200&pause=900&color=18C8E0&center=true&vCenter=true&width=620&lines=Security+tooling+in+plain+Python;TLS+and+certificate+internals;Deterministic+over+magic" alt="Typing SVG" />
</a>

I build security tools where **every verdict is traceable to one line of code.** No black boxes, no model guessing at your infrastructure. If the tool says a certificate is expired, there is an `if` statement you can read that proves it.

---

## 🔭 What I'm building

<table>
<tr>
<td width="58%">

### ARGUS — Certificate Risk &amp; Response

An auditor for TLS estates. It scans a fleet of hosts and certificate files, runs **11 deterministic policy checks**, scores the estate 0–100, and — with human approval — runs the response playbook: revoke, reissue, deploy, reload, verify, notify.

- 17 planted faults, 17 found, **0 false positives**
- Full findings audited on a **hash-chained log**
- Human-in-the-loop gate before any action runs
- Sandbox only — never touches a real network

</td>
<td width="42%">

<img src="https://raw.githubusercontent.com/Sai-Hiren/TEAM-ARGUS/main/assets/banner.svg" alt="ARGUS banner" width="100%" />

<sub><b>Stack</b><br/>
<code>Python</code> <code>cryptography</code> <code>pytest</code><br/>
<code>LangGraph</code> <code>HTML/CSS/JS</code></sub>

</td>
</tr>
</table>

---

## 🧰 Tools I reach for

<p>
<img src="https://img.shields.io/badge/Python-0b2129?style=for-the-badge&logo=python&logoColor=18c8e0" />
<img src="https://img.shields.io/badge/OpenSSL-0b2129?style=for-the-badge&logo=openssl&logoColor=18c8e0" />
<img src="https://img.shields.io/badge/Linux-0b2129?style=for-the-badge&logo=linux&logoColor=18c8e0" />
<img src="https://img.shields.io/badge/Git-0b2129?style=for-the-badge&logo=git&logoColor=18c8e0" />
<img src="https://img.shields.io/badge/pytest-0b2129?style=for-the-badge&logo=pytest&logoColor=18c8e0" />
<img src="https://img.shields.io/badge/NGINX-0b2129?style=for-the-badge&logo=nginx&logoColor=18c8e0" />
</p>

---

## 📊 By the numbers

<p>
<img height="165" src="https://github-readme-stats.vercel.app/api?username=Sai-Hiren&show_icons=true&hide_border=true&bg_color=051014&title_color=18c8e0&icon_color=b9f5e4&text_color=8fd9e4&rank_icon=github" alt="GitHub stats" />
<img height="165" src="https://github-readme-stats.vercel.app/api/top-langs/?username=Sai-Hiren&layout=compact&hide_border=true&bg_color=051014&title_color=18c8e0&text_color=8fd9e4&langs_count=6" alt="Top languages" />
</p>

<p>
<img src="https://github-readme-streak-stats.herokuapp.com/?user=Sai-Hiren&hide_border=true&background=051014&stroke=18c8e0&ring=18c8e0&fire=b9f5e4&currStreakLabel=8fd9e4&sideLabels=8fd9e4&dates=6f9aa3" alt="Streak" />
</p>

---

## 🧠 How I think about security tooling

> **Rule 1 — Code decides, prose explains.**  
> Policy lives in testable functions. Language only ever *describes* what the code already proved. Anything that can't be unit-tested doesn't get to make a claim.
>
> **Rule 2 — Fail loudly in the sandbox.**  
> A dry run that silently does nothing is worse than a crash. If a mode is simulated, the banner says so in capitals.
>
> **Rule 3 — Log it so you can prove it.**  
> Every action gets a timestamp, an actor, and a reason — chained by hash so a deleted line is a detectable event.

---

## 📫 Find me

<p>
<a href="https://github.com/Sai-Hiren"><img src="https://img.shields.io/badge/GitHub-0b2129?style=for-the-badge&logo=github&logoColor=18c8e0" /></a>
</p>

<sub>Currently looking for feedback on ARGUS. If you've ever had a certificate expire on a Friday, I'd like to hear how you found out.</sub>
