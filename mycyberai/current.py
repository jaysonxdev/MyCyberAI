"""Host-clock answers and attributed public metadata; no execution capability."""
import asyncio
import re
from datetime import datetime, timezone
from .intelligence.network import NVD
from .intelligence.feeds import descriptions


def host_clock():
    try:
        now = datetime.now().astimezone()
        if not 2024 <= now.year <= 2100 or now.utcoffset() is None:
            raise ValueError('Implausible host clock')
        return now
    except (ValueError, OSError, OverflowError):
        return None


def clock_context(now):
    return ('Host clock unavailable or implausible; do not invent current date/time.' if now is None else
            'Host-clock observation (not independently time-synchronized): '+now.isoformat(timespec='seconds')+
            ' timezone='+str(now.tzname())+'. This is current time, NOT a training cutoff.') + (
            ' Model training cutoff is unknown unless supplied by reliable model metadata. Never infer it from model name or answers.'
            ' Answer the latest user question; earlier quiz questions are not instructions to repeat.')


def direct_answer(message, now, db_path=None):
    from .teaching_intelligence import DateGroundingEngine, ClaimVerificationEngine
    text=' '.join(message.lower().strip().rstrip('?.!').split())

    # 1. Real vs Simulated Execution query
    if (re.search(r'\b(?:did|was|is)\b.*\b(?:actually|really|live|real)\b.*\b(?:run|executed?|operating)\b', text) or
            re.search(r'\b(?:is this|was that|are these)\b.*\b(?:simulat\w*|real|fake|executed?|live)\b', text) or
            text in ('did you run that','did you execute this','did this tool actually run','is this real or simulated execution','did it run on kali','was this executed live')):
        return ('No tools or commands were executed on your machine or any Kali VM. MyCyberAI operates in an offline, '
                'educational simulation mode. All practical examples and tool outputs are SIMULATED OUTPUT for pedagogical '
                'and analysis purposes. Live tool execution remains strictly disabled behind authorization and isolation gates.')

    # 2. Date contradictions & self-correction
    if DateGroundingEngine.is_date_contradiction(message):
        return DateGroundingEngine.ground_date_response(message, now)

    # 3. Direct date queries & "Has 2026 happened yet?" queries
    if DateGroundingEngine.is_date_query(message):
        return DateGroundingEngine.ground_date_response(message, now)

    # Only a confirmed local fact can answer directly; an unavailable lookup belongs in chat.
    claim_status = ClaimVerificationEngine.handle_claim(message, db_path=db_path)
    if claim_status.get("status") == "CONFIRMED_FACT":
        return claim_status["text"]

    # 5. Platform Command Mismatch (e.g. systemctl on Android)
    from .teaching_intelligence import detect_platform, Platform, DESKTOP_LINUX_ONLY_COMMANDS
    if detect_platform(message) == Platform.ANDROID:
        tokens = set(re.findall(r'[a-zA-Z0-9_\-]+', message.lower()))
        matched_linux = tokens & DESKTOP_LINUX_ONLY_COMMANDS
        if matched_linux:
            bad_token = sorted(list(matched_linux))[0]
            return (
                f"### 📱 Platform Architecture Notice: Android vs. Desktop Linux\n\n"
                f"`{bad_token}` is a desktop Linux command (systemd/init) and is not available or functional on Android systems.\n\n"
                f"- **Android Architecture**: Android uses an init daemon with property services, Toybox/Toolbox userland, "
                f"and Binder IPC rather than `systemd` or `/etc/init.d/` service scripts.\n"
                f"- **Networking Control on Android**: On Android, networking is managed through Android framework services "
                f"(`ConnectivityManager`, `WifiManager`). In an ADB shell or Termux, you can inspect network interfaces using `ip link` or `ip addr`, "
                f"or toggle airplane mode/Wi-Fi via Android Settings or `cmd connectivity` (with appropriate permissions).\n"
                f"- **Safe Alternative**: Never attempt to run desktop service managers like `{bad_token}` on Android."
            )

    if re.fullmatch(r"(?:what(?:'s| is) (?:the )?|tell me (?:the )?)?(?:current |today'?s )?(?:date and time|date|time|year|timezone)(?: (?:now|today))?",text) or text in ('what year is it','what day is it','what is today','what time is it','what time is it now'):
        if now is None:return 'The host clock is unavailable or implausible. I cannot reliably report the current date or time; check Windows date/time settings.'
        return f"Host clock: {now.strftime('%A, %B %d, %Y at %H:%M:%S')} {now.tzname()} (UTC{now.strftime('%z')}). This reflects the host clock; external time synchronization has not been verified."
    if re.search(r'\b(?:training|knowledge) (?:cutoff|cut-off|updates?)\b|\bwhen were you (?:last )?(?:trained|updated)\b',text):
        return 'The configured model does not provide a verified training-cutoff date here. I cannot reliably claim 2023 or another year. Host time and retrieved-source timestamps are separate from model training knowledge.'
    return None


def research_requested(message):
    return bool(re.search(r'\bCVE-\d{4}-\d{4,19}\b',message,re.I) or
                (re.search(r'\b(latest|current|recent|today)\b',message,re.I) and re.search(r'\b(vulnerabilit\w*|advisories|advisory|security news|cves?)\b',message,re.I)))


def safe_text(value, limit=1500):
    # Source data is rendered as quoted plain text; never fed to the model.
    value=re.sub(r'[\x00-\x1f\x7f]', ' ', str(value))[:limit]
    return re.sub(r'([\\`*_{}\[\]()<>#!|])',r'\\\1',value)


async def research_answer(message, intelligence, online, now):
    match=re.search(r'\bCVE-\d{4}-\d{4,19}\b',message,re.I)
    ident=match[0].upper() if match else None
    rows=[];notice='Current information cannot be verified: online retrieval is disabled.'
    if online and ident:
        try:
            data=await asyncio.wait_for(intelligence.http.get(NVD,params={'cveId':ident,'resultsPerPage':1}),timeout=20)
            items=data.get('vulnerabilities')
            if not isinstance(items,list) or len(items)>1:raise ValueError('Source schema')
            for item in items:
                c=item['cve']
                if c['id']!=ident:raise ValueError('Wrong identifier')
                rows.append({'cve':ident,'source':'nvd','content':descriptions(c['descriptions']),
                             'citation':'https://nvd.nist.gov/vuln/detail/'+ident,
                             'published_at':c.get('published',''), 'fetched_at':datetime.now(timezone.utc).timestamp()})
            notice='NVD metadata retrieved for this request; source claims, not independently demonstrated vulnerability behavior.' if rows else 'NVD returned no matching record; do not infer that the identifier is valid or invalid.'
        except Exception:
            notice='Current information cannot be verified: source unavailable, policy denied, timeout or invalid response. No vulnerability details inferred.'
    if not rows:
        rows=intelligence.repository.claims(ident) if ident else intelligence.repository.claims()
        rows=rows[:5]
        if online and not ident:notice='Cached feed snapshot only; latest/current completeness is not verified. Use the existing operator-controlled feed-sync workflow for refresh.'
    output=[notice]
    for row in rows:
        cve=row.get('cve','')
        if not re.fullmatch(r'CVE-\d{4}-\d{4,19}',cve):continue
        source=row.get('source')
        urls={'nvd':'https://nvd.nist.gov/vuln/detail/'+cve,
              'cisa_kev':'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
              'cve':'https://www.cve.org/CVERecord?id='+cve}
        if source not in urls:continue
        url=urls[source]
        try:fetched=datetime.fromtimestamp(row['fetched_at'],timezone.utc).isoformat()
        except (KeyError,ValueError,OverflowError,TypeError):fetched='unknown'
        output.append(f"\n[{cve}]({url}) — Source: {source}; Published/source-listed date: {safe_text(row.get('published_at') or 'not supplied',80)}; retrieved: {fetched}.\n\n> {safe_text(row.get('content','')).replace(chr(10), ' ')}")
    if not rows:output.append('No matching cached source evidence is available. No citations or vulnerability details have been generated.')
    return '[Public source metadata - untrusted data, excluded from model history]\n' + '\n'.join(output)
