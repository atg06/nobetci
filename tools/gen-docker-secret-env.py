#!/usr/bin/env python3
"""docker-secret-in-env şablonunun RE2 uyumlu regex'ini üretir (K-052).

RE2'de lookahead/geri-başvuru yoktur; "_FILE/_PATH/_DIR/_URL/_ENDPOINT ile biten ad" ve
"/run/secrets ile başlayan değer" dışlamaları, sonek/önek ağaçlarından üretilen tümleyen
ifadelerle yapılır. Çıktı (tek satır, sonda satır sonu yok) templates/docker/docker-secret-in-env.yaml
içindeki regex ile birebir aynı olmalıdır: `make gen-check` (ya da `go test ./tools/...`) bunu doğrular.

Kullanım: python3 tools/gen-docker-secret-env.py > regex.txt
"""
import re
import sys

def esc(s): return re.escape(s).replace('\\_','_').replace('\\-','-')
# docker env name
ANY='[A-Z0-9_]'
# class for "not child" must be within name chars; negated class OK since name chars are delimited later
# restrict to name charset: use [A-Z0-9_] minus children instead
def build_name(req=False):
    root={}
    for s in ['_file','_path','_dir','_url','_endpoint']:
        n=root
        for ch in reversed(s): n=n.setdefault(ch,{})
        n['$']=True
    alpha='abcdefghijklmnopqrstuvwxyz0123456789_'
    def S(node,path,isroot=False):
        kids=[c for c in node if c!='$']
        allowed=''.join(ch for ch in alpha if ch not in kids)
        cls='['+allowed.upper()+']'  # (?i) makes it case-insens
        base=ANY+'*'+cls
        out=[]
        if isroot: out.append(base)
        else: out.append(('(?:'+base+')' if not req else '(?:'+base+')')+('' if req else '?')+path.upper())
        for c in kids:
            ch=node[c]
            if ch.get('$'): continue
            out.append(S(ch,c+path))
        return '(?:'+'|'.join(out)+')'
    return S(root,'',True)
name_good=build_name()
name_good_req=build_name(True)
words=r'(?:[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?))'
tailA='(?:'+ANY+'*'+'(?:'+name_good+'))?'
# tail must itself end good; name_good already starts with ANY* so tail = optional name_good
# but name_good at root needs nonempty good end: ok
segs=r'(?:(?:[A-Z0-9_]*_)?(?:PASSPHRASE|PASS)|[A-Z0-9_]+_PWD)'
segtail='(?:_'+name_good_req+')?'
NAME='(?:'+words+'(?:'+name_good+')?|'+segs+segtail+')'
# value: not starting with $ / quote-$ / /run/secrets
def build_prefix_not(prefix):
    # first char/next chars: value (after optional quote) must not start with prefix, nor '$'
    # generate: not-prefix alternation
    alts=[r'[^$\s"\''+('/' if prefix else '')+']' ]
    cur=''
    for i,ch in enumerate(prefix):
        # matched prefix[:i], next char differs
        nxt='[^\\s'+re.escape(ch)+']' if i>0 else None
        if i==0: continue
        alts.append(esc(prefix[:i])+nxt)
    return alts
pref='/run/secrets'
alts=[r'[^$\s"\'/]']
for i in range(1,len(pref)+1):
    ch=pref[i]if i<len(pref) else None
    if ch is None: break
    alts.append(esc(pref[:i])+'[^\\s'+(re.escape(ch))+']')
VALUE='(?:'+'|'.join(alts)+')[^\\s]*'
# '/' alone followed by space/end: "/"+(\s) allowed? skip
rx=r'(?mi)^(?:ENV|ARG)\s+(?:[^\s=]+=(?:"[^"]*"|\'[^\']*\'|\S*)\s+)*'+NAME+r'(?:=|\s+)["\']?'+VALUE

sys.stdout.write(rx)
