import re,glob,icu
pat=re.compile(r'(?:Regex|\ball)\(\s*("""(.*?)"""|"((?:\\.|[^"\\])*)")',re.S); n=bad=0
for f in glob.glob('./*/src/main/kotlin/**/*.kt',recursive=True):
    s=open(f).read()
    for m in pat.finditer(s):
        t=m.group(2) if m.group(2) is not None else re.sub(r'\\(u[0-9a-fA-F]{4}|.)',lambda k:chr(int(k[1][1:],16)) if len(k[1])==5 else {'n':'\n','t':'\t','r':'\r'}.get(k[1],k[1]),m.group(3))
        dyn=re.search(r'\$(\{[^}]*\}|[A-Za-z]\w*)',t); u=re.sub(r'\$\{[^}]*\}|\$[A-Za-z]\w*','X',t); n+=1
        line=s[:m.start()].count('\n')+1
        opts=0
        try: icu.RegexPattern.compile(u,opts)
        except Exception as e: bad+=1; print('BAD',f.split('/')[-1],line,u,'|',str(e)[:90])
        else:
            if dyn or re.search(r'\[[^\\\]]*\[',u) or '&&' in u: print('look',f.split('/')[-1],line,repr(t)[:150])
    for m in re.finditer(r'\.(toRegex|toPattern)\(|Pattern\.compile\(',s): print('other',f.split('/')[-1],s[:m.start()].count('\n')+1)
print(n,'patterns,',bad,'refused by ICU')
