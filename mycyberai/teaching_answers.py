"""Conservative formative-answer checks. Unparsed prose never establishes mastery."""
import re


def normalize(text):return re.sub(r'\s+',' ',text.casefold().strip().strip('.!?`"\' '))


def answer_correct(answer,question,expected):
    low=normalize(answer);expected=normalize(expected)
    if re.search(r'\b(?:guess|maybe|perhaps|probably|not sure)\b',low):return False
    if expected=='blueprint and instance':
        if low in ('blueprint and instance','class and object','class and instance','blueprint and object'):return True
        quoted=re.findall(r'`([^`]+)`',question)
        first=next((v for v in quoted if re.fullmatch(r'\w+',v)),None)
        second=next((re.match(r'(\w+)\s*=',v).group(1) for v in quoted if re.match(r'\w+\s*=',v)),None)
        if not first or not second:return False
        a,b=re.escape(first.casefold()),re.escape(second.casefold())
        clauses=re.split(r';\s*|\s+and\s+(?=(?:'+a+'|'+b+r')\s+is\b)|[,.]\s*(?=(?:'+a+'|'+b+r')\s+is\b)',low)
        roles={}
        for clause in clauses:
            m=re.fullmatch(r'('+a+'|'+b+r')\s+is\s+(?:a |an |the )?(class|blueprint|template|instance|object)(?:,?\s+not\s+(?:a |an |the )?(class|blueprint|template|instance|object))?',clause.strip(' .'))
            if not m or m[1] in roles:return False
            role='class' if m[2] in ('class','blueprint','template') else 'instance'
            if m[3] and ('class' if m[3] in ('class','blueprint','template') else 'instance')==role:return False
            roles[m[1]]=role
        return roles=={first.casefold():'class',second.casefold():'instance'}
    aliases={'4':{'four','read is 4','read=4','4 (read)'},'7':{'seven','age is 7','age = 7'},'/':{'root','slash','root directory','the root directory'},'no':{'it does not','not encrypted','unencrypted','plain text','cleartext','false'},'ttl':{'time to live'},'ip address':{'an ip address','ip'},'requires second factor':{'requires a second factor','it requires a second factor','a second distinct factor'}}
    if expected=='no' and not re.search(r'encrypt|cleartext|plain.?text',question,re.I):aliases['no']={'false'}
    if expected.startswith('%') and re.fullmatch(r'%[a-f0-9]{2}',expected):
        return bool(re.fullmatch(r'(?:search for |look for |find )?'+re.escape(expected)+r'(?: in the query string)?',low))
    return low==expected or low in aliases.get(expected,set())


def confirmed_resolution(text):
    low=text.casefold().strip()
    if any(c in low for c in ('?',"'",'"')):return False
    if re.search(r'\b(?:not|never|haven.?t|cannot|can.t|could|would|if|instructions?|tutorial|example|another|other|laptop|error|failed|fails|still|again later|log file|untested)\b',low):return False
    if re.fullmatch(r'(?:it|that) (?:worked|works)[.!] (?:the )?(?:device|command|connection|application|website|program|service) (?:is (?:showing|working|responding|reachable)|responds|starts)(?: now)?[.!]*',low):return True
    return bool(re.fullmatch(r'(?:i (?:tested|retried|ran) (?:it|the command|the fix|the solution)(?: again)? and (?:it )?(?:now )?(?:works|worked)|(?:it |that )?(?:now )?(?:works|worked)|now it works(?: and shows device authorized)?|it is fixed|fixed|resolved|problem solved)[.!]*',low))
