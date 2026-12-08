"""Bounded lesson navigation/context; never authorizes execution."""
NAVIGATION = {
    'continue': 'Continue the current lesson from its next unfinished subsection. Do not repeat completed sections.',
    'next': 'Teach the next numbered chapter in the existing syllabus. Keep its ordering and topic.',
    'previous': 'Revisit the previous numbered chapter in the existing syllabus; label this as a review.',
}


def history_context(conversation, budget, turns):
    items=[m for m in conversation['messages'][-turns:] if m['status']=='complete'] if turns>0 else []
    budget=max(0,budget)
    if sum(len(m['content']) for m in items)<=budget:
        return [dict(role=m['role'],content=m['content']) for m in items]

    def shortened(content,available):
        if len(content)<=available:return content
        marker='\n[Context shortened; missing sections unknown.]\n'
        if available<=len(marker)+2:return content[-available:] if available else ''
        spare=available-len(marker);head=min(1200,spare//3)
        return content[:head]+marker+content[-(spare-head):]

    # Reserve learner context once, rather than repeatedly shrinking its share
    # as each newer assistant message is added. Text remains untrusted history.
    selected={}
    user_budget=min(budget*2//3,sum(len(m['content']) for m in items if m['role']=='user'))
    for index in range(len(items)-1,-1,-1):
        if items[index]['role']!='user' or user_budget<=0:continue
        content=shortened(items[index]['content'],user_budget)
        selected[index]=content;user_budget-=len(content)
    remaining=budget-sum(len(text) for text in selected.values())
    for index in range(len(items)-1,-1,-1):
        if items[index]['role']=='user' or remaining<=0:continue
        content=shortened(items[index]['content'],remaining)
        selected[index]=content;remaining-=len(content)
    return [dict(role=items[i]['role'],content=selected[i]) for i in sorted(selected)]


def navigation_message(conversation, message, action):
    if action == 'ask':
        return message
    if not any(m['role'] == 'assistant' and m['status'] == 'complete' for m in conversation['messages']):
        raise ValueError('A completed lesson is required before navigation')
    # Bound consecutive Continue calls across requests/restarts. Explicit new
    # questions/chapter changes reset this user-controlled generation budget.
    recent = [m['content'] for m in conversation['messages'] if m['role'] == 'user']
    count = 0
    for item in reversed(recent):
        if item != NAVIGATION['continue']:
            break
        count += 1
    if action == 'continue' and count >= 4:
        raise ValueError('Continuation limit reached; select a chapter or ask a focused question')
    return NAVIGATION[action]
