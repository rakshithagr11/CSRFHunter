"""Python port of mitch-ext/sensitivity.js feature extraction (same order as features_matrix.csv)."""
import re

KEYWORDS = ['create','add','set','delete','update','remove','friend','setting','password','token',
            'change','action','pay','login','logout','post','comment','follow','subscribe','sign','view']
METHODS = ['PUT','DELETE','POST','GET','OPTIONS']

FEATURE_NAMES = (['numOfParams','numOfBools','numOfIds','numOfBlobs','reqLen']
                 + [f'{k}{s}' for k in KEYWORDS for s in ('InPath','InParams')]
                 + ['isPUT','isDELETE','isPOST','isGET','isOPTIONS'])

# \Z = end of string only, matching JavaScript's non-multiline "$"
_ID = re.compile(r'^[0-9]{14}|[0-9\-a-fA-F]{20,}\Z')
_BLOB = re.compile(r'^[^\s]{20,}\Z')

def _s(v):
    """JavaScript String(value): arrays are joined with commas."""
    if isinstance(v, (list, tuple)):
        return ','.join(str(x) for x in v)
    return str(v)

def _u16len(s):
    return len(s.encode('utf-16-le')) // 2   # JS string length counts UTF-16 units

def _in_path(url, needle):
    # NOTE: the extension code starts at index 2 (which includes the hostname), but the published
    # features_matrix.csv matches only when the hostname is skipped (index 3). We follow the CSV.
    toks = url.split('/')
    return int(any(needle.lower() in t.lower() for t in toks[3:]))

def _in_params(params, needle):
    return int(any(needle.lower() in p.lower() for p in params))

def extract(method, url, params):
    """method: 'GET'; url: scheme://hostname/path (NO query string, NO port); params: dict name -> list of values."""
    vals = {p: _s(v) for p, v in params.items()}
    f = [len(vals),
         sum(v in ('true','false','1','0') for v in vals.values()),
         sum(bool(_ID.search(v)) for v in vals.values()),
         sum(bool(_BLOB.search(v)) for v in vals.values()),
         sum(_u16len(p) + _u16len(v) for p, v in vals.items())]
    for k in KEYWORDS:
        f.append(_in_path(url, k)); f.append(_in_params(vals, k))
    m = method.upper()
    f += [int(m == x) for x in METHODS]
    return f