import os
import email
import email.policy
import base64
import json
import re
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import parsedate_to_datetime
from flask import Flask, request, jsonify, render_template, send_file
from io import BytesIO
from datetime import timezone

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 25 * 1024 * 1024

def decode_mime_words(s):
    if not s:
        return ''
    try:
        return str(make_header(decode_header(s)))
    except Exception:
        return s

def get_inline_images(msg):
    """
    Collect all inline/related image parts keyed by their Content-ID.
    Returns dict: { 'image001.jpg@domain' : 'data:image/jpeg;base64,...' }
    """
    cid_map = {}
    for part in msg.walk():
        cid = part.get('Content-ID', '')
        if not cid:
            continue
        ct = part.get_content_type()
        if not ct.startswith('image/'):
            continue
        payload = part.get_payload(decode=True)
        if not payload:
            continue
        # Strip angle brackets from Content-ID: <image001.jpg@domain>
        cid_clean = cid.strip('<>').strip()
        b64 = base64.b64encode(payload).decode()
        cid_map[cid_clean] = f'data:{ct};base64,{b64}'
    return cid_map

def resolve_cid_images(html, cid_map):
    """Replace cid: src references with inline data URIs."""
    if not cid_map:
        return html
    def replacer(m):
        cid_ref = m.group(1).strip()
        data_uri = cid_map.get(cid_ref)
        if data_uri:
            return f'src="{data_uri}"'
        return m.group(0)
    return re.sub(r'src=["\']cid:([^"\']+)["\']', replacer, html, flags=re.IGNORECASE)

def get_body_parts(msg):
    html_body = None
    text_body = None
    cid_map = get_inline_images(msg)

    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            cd = str(part.get('Content-Disposition', ''))
            if 'attachment' in cd:
                continue
            if ct == 'text/html' and html_body is None:
                payload = part.get_payload(decode=True)
                charset = part.get_content_charset() or 'utf-8'
                try:
                    html_body = payload.decode(charset, errors='replace')
                except Exception:
                    html_body = payload.decode('utf-8', errors='replace')
            elif ct == 'text/plain' and text_body is None:
                payload = part.get_payload(decode=True)
                charset = part.get_content_charset() or 'utf-8'
                try:
                    text_body = payload.decode(charset, errors='replace')
                except Exception:
                    text_body = payload.decode('utf-8', errors='replace')
    else:
        ct = msg.get_content_type()
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or 'utf-8'
            decoded = payload.decode(charset, errors='replace')
            if ct == 'text/html':
                html_body = decoded
            else:
                text_body = decoded

    if html_body and cid_map:
        html_body = resolve_cid_images(html_body, cid_map)

    return html_body, text_body

def get_attachments(msg):
    attachments = []
    for part in msg.walk():
        cd = str(part.get('Content-Disposition', ''))
        ct = part.get_content_type()
        filename = part.get_filename()
        if filename:
            filename = decode_mime_words(filename)
        if 'attachment' in cd or (filename and ct != 'text/plain' and ct != 'text/html'):
            payload = part.get_payload(decode=True)
            size = len(payload) if payload else 0
            attachments.append({
                'filename': filename or 'unnamed',
                'content_type': ct,
                'size': size,
                'data': base64.b64encode(payload).decode() if payload else ''
            })
    return attachments

def analyze_security(msg):
    flags = []
    headers = {}
    for k, v in msg.items():
        kl = k.lower()
        if kl not in headers:
            headers[kl] = v
    received_spf = headers.get('received-spf', '')
    if 'pass' in received_spf.lower():
        flags.append({'label': 'SPF', 'status': 'pass', 'detail': received_spf[:80]})
    elif received_spf:
        flags.append({'label': 'SPF', 'status': 'fail', 'detail': received_spf[:80]})
    else:
        flags.append({'label': 'SPF', 'status': 'unknown', 'detail': 'No SPF record found'})
    dkim = headers.get('dkim-signature', '')
    auth_results = headers.get('authentication-results', '')
    if 'dkim=pass' in auth_results.lower():
        flags.append({'label': 'DKIM', 'status': 'pass', 'detail': 'Signature verified'})
    elif dkim:
        flags.append({'label': 'DKIM', 'status': 'unknown', 'detail': 'Signature present, unverified'})
    else:
        flags.append({'label': 'DKIM', 'status': 'fail', 'detail': 'No DKIM signature'})
    if 'dmarc=pass' in auth_results.lower():
        flags.append({'label': 'DMARC', 'status': 'pass', 'detail': 'Policy satisfied'})
    elif 'dmarc=fail' in auth_results.lower():
        flags.append({'label': 'DMARC', 'status': 'fail', 'detail': 'Policy failed'})
    else:
        flags.append({'label': 'DMARC', 'status': 'unknown', 'detail': 'No DMARC result'})
    from_addr = headers.get('from', '')
    reply_to  = headers.get('reply-to', '')
    if reply_to and from_addr:
        from_domain  = re.search(r'@([\w.\-]+)', from_addr)
        reply_domain = re.search(r'@([\w.\-]+)', reply_to)
        if from_domain and reply_domain and from_domain.group(1) != reply_domain.group(1):
            flags.append({'label': 'REPLY-TO', 'status': 'warn',
                          'detail': f'Reply-To domain differs: {reply_domain.group(1)}'})
    html_body, _ = get_body_parts(msg)
    if html_body:
        ext_imgs = re.findall(r'<img[^>]+src=["\']https?://[^"\']+["\']', html_body, re.IGNORECASE)
        if ext_imgs:
            flags.append({'label': 'TRACKING', 'status': 'warn',
                          'detail': f'{len(ext_imgs)} external image(s) may track opens'})
    return flags

def extract_headers(msg):
    important = ['from', 'to', 'cc', 'bcc', 'subject', 'date', 'reply-to',
                 'message-id', 'in-reply-to', 'references', 'x-mailer',
                 'user-agent', 'content-type', 'mime-version']
    key_headers = {}
    all_headers = []
    seen = set()
    for key, val in msg.items():
        k_lower = key.lower()
        decoded_val = decode_mime_words(val)
        all_headers.append({'key': key, 'value': decoded_val})
        if k_lower in important and k_lower not in seen:
            key_headers[k_lower] = decoded_val
            seen.add(k_lower)
    return key_headers, all_headers

def parse_received_hops(msg):
    received_vals = [v for k, v in msg.items() if k.lower() == 'received']
    received_vals = list(reversed(received_vals))
    hops = []
    for raw in received_vals:
        hop = {'raw': raw.strip(), 'from': '', 'by': '', 'with': '', 'timestamp': None, 'ts_str': ''}
        m = re.search(r'\bfrom\s+([\w.\-\[\]:]+)', raw, re.IGNORECASE)
        if m:
            hop['from'] = m.group(1)
        m = re.search(r'\bby\s+([\w.\-]+)', raw, re.IGNORECASE)
        if m:
            hop['by'] = m.group(1)
        m = re.search(r'\bwith\s+([\w]+)', raw, re.IGNORECASE)
        if m:
            hop['with'] = m.group(1).upper()
        m = re.search(r';\s*(.+)$', raw, re.DOTALL)
        if m:
            ts_raw = m.group(1).strip().replace('\n', ' ').replace('\r', '')
            hop['ts_str'] = ts_raw
            try:
                dt = parsedate_to_datetime(ts_raw)
                hop['timestamp'] = dt.astimezone(timezone.utc).isoformat()
            except Exception:
                hop['timestamp'] = None
        hops.append(hop)
    from datetime import datetime
    for i, hop in enumerate(hops):
        hop['delay_sec'] = None
        if i > 0 and hop['timestamp'] and hops[i-1]['timestamp']:
            try:
                t1 = datetime.fromisoformat(hops[i-1]['timestamp'])
                t2 = datetime.fromisoformat(hop['timestamp'])
                hop['delay_sec'] = round((t2 - t1).total_seconds())
            except Exception:
                pass
    return hops

def extract_links(html_body, text_body):
    links = []
    seen_urls = set()
    def add(url, text, source):
        url = url.strip()
        if not url or url.startswith('mailto:') or url.startswith('#'):
            return
        if url not in seen_urls:
            seen_urls.add(url)
            mismatch = False
            if text and text.strip() and text.strip() != url:
                url_domain = re.search(r'https?://([^/\s?#]+)', url)
                text_url   = re.search(r'https?://([^/\s?#]+)', text)
                if url_domain and not text_url:
                    mismatch = True
                elif url_domain and text_url:
                    mismatch = url_domain.group(1) != text_url.group(1)
            links.append({'url': url, 'text': text[:120] if text else '', 'source': source, 'mismatch': mismatch})
    if html_body:
        for m in re.finditer(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html_body, re.IGNORECASE | re.DOTALL):
            url  = m.group(1)
            text = re.sub(r'<[^>]+>', '', m.group(2)).strip()
            add(url, text, 'html')
    if text_body:
        for m in re.finditer(r'https?://[^\s<>"\']+', text_body):
            add(m.group(0), '', 'text')
    return links

def parse_raw(raw_bytes, filename):
    msg = message_from_bytes(raw_bytes, policy=email.policy.compat32)
    key_headers, all_headers = extract_headers(msg)
    html_body, text_body = get_body_parts(msg)
    attachments = get_attachments(msg)
    security = analyze_security(msg)
    hops = parse_received_hops(msg)
    links = extract_links(html_body, text_body)
    return {
        'key_headers': key_headers,
        'all_headers': all_headers,
        'html_body': html_body,
        'text_body': text_body,
        'attachments': [{k: v for k, v in a.items() if k != 'data'} for a in attachments],
        'attachments_data': attachments,
        'security': security,
        'hops': hops,
        'hop_count': len(hops),
        'links': links,
        'raw_size': len(raw_bytes),
        'filename': filename,
    }

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/parse', methods=['POST'])
def parse_eml():
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    f = request.files['file']
    if not f.filename.endswith('.eml'):
        return jsonify({'error': 'File must be a .eml file'}), 400
    return jsonify(parse_raw(f.read(), f.filename))

@app.route('/diff', methods=['POST'])
def diff_eml():
    if 'file_a' not in request.files or 'file_b' not in request.files:
        return jsonify({'error': 'Two files required (file_a, file_b)'}), 400
    fa = request.files['file_a']
    fb = request.files['file_b']
    da = parse_raw(fa.read(), fa.filename)
    db = parse_raw(fb.read(), fb.filename)
    def hdr_dict(all_headers):
        d = {}
        for h in all_headers:
            k = h['key'].lower()
            d.setdefault(k, []).append(h['value'])
        return d
    ha = hdr_dict(da['all_headers'])
    hb = hdr_dict(db['all_headers'])
    all_keys = sorted(set(list(ha.keys()) + list(hb.keys())))
    diff_rows = []
    for k in all_keys:
        va = ha.get(k, [])
        vb = hb.get(k, [])
        if va and not vb:
            status = 'only_a'
        elif vb and not va:
            status = 'only_b'
        elif va != vb:
            status = 'differ'
        else:
            status = 'same'
        diff_rows.append({'key': k, 'a': va, 'b': vb, 'status': status})
    return jsonify({
        'filename_a': da['filename'],
        'filename_b': db['filename'],
        'diff': diff_rows,
        'summary': {
            'same':   sum(1 for r in diff_rows if r['status'] == 'same'),
            'differ': sum(1 for r in diff_rows if r['status'] == 'differ'),
            'only_a': sum(1 for r in diff_rows if r['status'] == 'only_a'),
            'only_b': sum(1 for r in diff_rows if r['status'] == 'only_b'),
        }
    })

@app.route('/attachment', methods=['POST'])
def download_attachment():
    data = request.get_json()
    raw = base64.b64decode(data.get('data', ''))
    return send_file(BytesIO(raw), mimetype=data.get('content_type', 'application/octet-stream'),
                     as_attachment=True, download_name=data.get('filename', 'attachment'))

if __name__ == '__main__':
    app.run(debug=True, port=5000)
