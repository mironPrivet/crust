#!/usr/bin/env python3
"""Удаляет items под #[cfg(feature="trojan"|"vmess")] (и all(ss,trojan)); из any(...) вырезает термы."""
import re,sys
DEAD=("trojan","vmess")
simple=re.compile(r'^\s*#\[cfg\((?:feature = "(trojan|vmess)"|all\(feature = "ss", feature = "trojan"\))\)\]\s*$')
def item_end(s,i):
    n=len(s); depth=0; j=i
    first=s[i:s.index('\n',i)]
    kw=re.match(r'\s*(pub(\([^)]*\))?\s+)?(async\s+|unsafe\s+|const\s+)*(fn|impl|struct|enum|mod|use|trait|const|static|type|let|extern|macro_rules)\b',first)
    comma_ends = (not kw) or ('=>' in first)
    while j<n:
        c=s[j]
        if s.startswith("//",j): j=s.index("\n",j) if "\n" in s[j:] else n; continue
        if s.startswith("/*",j): j=s.index("*/",j)+2; continue
        if c=='"':
            j+=1
            while s[j]!='"':
                j+=2 if s[j]=="\\" else 1
            j+=1; continue
        if c=='r' and re.match(r'r#*"',s[j:j+4]):
            m=re.match(r'r(#*)"',s[j:]); h=m.group(1); j+=m.end(); e='"'+h; j=s.index(e,j)+len(e); continue
        if c=="'":
            m=re.match(r"'(\\.[^']*|[^\\'])'",s[j:])
            if m: j+=m.end(); continue
        if c in "([{": depth+=1
        elif c in ")]}":
            depth-=1
            if depth==0 and c=="}":
                k=j+1
                m=re.match(r"\s*else\b",s[k:])
                if m: j=k+m.end(); continue
                m=re.match(r"[ \t]*,",s[k:])
                return k+(m.end() if m else 0)
        elif c==";" and depth==0: return j+1
        elif c=="," and depth==0 and comma_ends: return j+1
        j+=1
    return n
def process(path):
    s=open(path).read(); out=[]; pos=0; changed=False
    lines=s.split("\n"); idx=0; res=[]; i=0
    text=s
    while True:
        m=re.search(r'^[ \t]*#\[cfg\((?:feature = "(?:trojan|vmess)"|all\(feature = "ss", feature = "trojan"\))\)\][ \t]*\n',text[pos:],re.M)
        if not m: out.append(text[pos:]); break
        a=pos+m.start(); b=pos+m.end()
        # skip further attrs/docs belonging to same item
        k=b
        while True:
            mm=re.match(r'[ \t]*(#\[[^\n]*\]|///[^\n]*)[ \t]*\n',text[k:])
            if not mm: break
            k+=mm.end()
        e=item_end(text,k)
        # eat trailing newline
        if text[e:e+1]=="\n": e+=1
        out.append(text[pos:a]); pos=e; changed=True
    s2="".join(out)
    # any(...) term removal
    def fix_any(mo):
        terms=[t.strip() for t in re.split(r',\s*',mo.group(1)) if t.strip()]
        terms=[t for t in terms if not re.fullmatch(r'feature = "(trojan|vmess)"',t)]
        if not terms: return "#[cfg(any())]"
        if len(terms)==1: return f"#[cfg({terms[0]})]"
        return "#[cfg(any("+", ".join(terms)+"))]"
    s3=re.sub(r'#\[cfg\(any\(([^\n]*?)\)\)\]',fix_any,s2)
    if s3!=s: open(path,"w").write(s3); return True
    return False
for p in sys.argv[1:]:
    if process(p): print("patched",p)
