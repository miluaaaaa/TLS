"""Show only the current HPC GPU allocation and nodes on mobile peek."""

import base64
import hashlib
import html
import re
import subprocess
import zlib
from datetime import datetime
from pathlib import Path

MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_PACKED_CHARS = 220000
ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')


def pack_report(text):
    raw = text.encode('utf-8')
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError('peek报告超过8MiB，未截断；请在终端检查异常输出。')
    packed = base64.b64encode(zlib.compress(raw)).decode('ascii')
    if len(packed) > MAX_PACKED_CHARS:
        raise ValueError('peek完整报告超过传输上限，未截断；请在终端查看。')
    return {'encoding': 'zlib-base64', 'data': packed, 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest()}


def unpack_report(value):
    if not isinstance(value, dict) or value.get('encoding') != 'zlib-base64':
        raise ValueError('peek报告格式无效')
    packed = str(value.get('data', ''))
    if len(packed) > MAX_PACKED_CHARS:
        raise ValueError('peek报告超过传输上限')
    decoder = zlib.decompressobj()
    raw = decoder.decompress(base64.b64decode(packed, validate=True), MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES or not decoder.eof or decoder.unused_data:
        raise ValueError('peek报告大小或压缩数据无效')
    if len(raw) != value.get('bytes') or hashlib.sha256(raw).hexdigest() != value.get('sha256'):
        raise ValueError('peek报告完整性校验失败')
    return raw.decode('utf-8')


def expand_nodes(expression):
    """Expand Slurm host lists without guessing how GPUs are distributed."""
    parts = re.split(r',(?=(?:[^\[\]]|\[[^\]]*\])*$)', expression)
    if len(parts) > 1:
        return [host for part in parts for host in expand_nodes(part)]
    match = re.search(r"\[([^\]]+)\]", expression)
    if not match:
        return [node for node in expression.split(',') if node]
    result = []
    for item in match.group(1).split(','):
        if '-' in item:
            low, high = item.split('-', 1)
            values = [str(n).zfill(len(low)) for n in range(int(low), int(high) + 1)]
        else:
            values = [item]
        for value in values:
            result.extend(expand_nodes(expression[:match.start()] + value + expression[match.end():]))
    return result


def gpu_summary(text):
    """Count allocated physical GPUs by node; pending requests never count."""
    nodes = {}
    if text.strip() in {'No jobs in the system', 'No jobs in the system.'}:
        text = ''
    for block in re.split(r'(?=\bJobId=)', text):
        if not block.strip():
            continue
        state = re.search(r'\bJobState=(\S+)', block)
        if not state:
            raise ValueError('无法识别GPU作业状态，请重新拉取。')
        if state.group(1) not in {'RUNNING', 'COMPLETING', 'SUSPENDED', 'CONFIGURING'}:
            continue
        total = re.search(r'^\s*(?:AllocTRES|TRES)=.*?gres/gpu=(\d+)(?:,|\s|$)', block, re.M)
        if not total or int(total.group(1)) == 0:
            continue
        counted = 0
        for row in re.finditer(r'^\s+Nodes=(\S+)[^\n]*?\bGRES=([^\n]*)', block, re.M):
            hosts = expand_nodes(row.group(1))
            entries = re.findall(r'gpu:(?:[^:,()]+:)?(\d+)\(IDX:([0-9,\-]+)\)', row.group(2))
            if not entries:
                raise ValueError('GPU分配明细不完整，请重新拉取。')
            indices = set()
            for count, index_list in entries:
                ids = set()
                for item in index_list.split(','):
                    low, _, high = item.partition('-')
                    ids.update(range(int(low), int(high or low) + 1))
                if len(ids) != int(count):
                    raise ValueError('GPU数量与分配明细不一致，请重新拉取。')
                indices.update(ids)
            for host in hosts:
                nodes.setdefault(host, set()).update(indices)
                counted += len(indices)
        if counted != int(total.group(1)):
            raise ValueError('GPU节点明细尚未完整，无法确定总卡数，请重新拉取。')
    total = sum(len(ids) for ids in nodes.values())
    lines = [f'当前占用 **{total} 张 GPU**']
    lines.extend(f'{host}：**{len(nodes[host])} 张**' for host in sorted(nodes))
    return '\n\n'.join(lines)


def collect_terminal_peek(timeout=45):
    command = ['ssh', '-i', str(Path.home() / '.ssh/ssh_hpc'),
               '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', 'hpc',
               'scontrol show job -dd -u "$(id -un)"']
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError('GPU占用查询超时，请重新拉取。') from None
    if result.returncode:
        raise RuntimeError('GPU占用查询失败，请重新拉取。')
    text = gpu_summary(result.stdout)
    return {'terminal_peek': True, 'answer': text,
            'peek_report': pack_report(text), 'exit_code': 0,
            'collected_at': datetime.now().astimezone().isoformat(),
            'command': 'Slurm GPU allocation by node'}


def mobile_text(text):
    """Reflow terminal rows vertically; retain every non-whitespace field."""
    text = ANSI.sub('', text).replace('\r\n', '\n')
    blocks = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.lstrip().startswith('|') and index + 1 < len(lines) and re.fullmatch(
                r'[\s|:\-]+', lines[index + 1]) and '-' in lines[index + 1]:
            columns = [item.strip() for item in line.strip().strip('|').split('|')]
            index += 2
            while index < len(lines) and lines[index].lstrip().startswith('|'):
                values = [item.strip() for item in lines[index].strip().strip('|').split('|')]
                blocks.append('\n'.join(f'{html.escape(columns[n] if n < len(columns) else str(n + 1))}：{html.escape(value)}'
                                        for n, value in enumerate(values)))
                index += 1
            continue
        index += 1
        if not line.strip():
            blocks.append('')
            continue
        # The terminal uses column padding; a phone needs one field per line.
        line = re.sub(r'\s{2,}', '\n', line.strip())
        line = re.sub(r' (?=[A-Za-z][A-Za-z0-9_/-]{0,35}=)', '\n', line)
        blocks.append(html.escape(line))
    return '\n\n'.join(blocks)


def report_pages(text, limit=3500):
    rendered = mobile_text(text)
    pages = []
    while rendered:
        end = min(limit, len(rendered))
        if end < len(rendered):
            boundary = rendered.rfind('\n', 0, end)
            if boundary > limit // 2:
                end = boundary + 1
        pages.append(rendered[:end])
        rendered = rendered[end:]
    return pages or ['终端peek无输出。']


def peek_card(report_id, report, page=0):
    pages = report_pages(report['text'])
    page = max(0, min(int(page), len(pages) - 1))
    actions = []
    for label, target in [('上一页', page - 1), ('下一页', page + 1)]:
        if 0 <= target < len(pages):
            actions.append({'tag': 'button', 'text': {'tag': 'plain_text', 'content': label},
                            'type': 'default', 'behaviors': [{'type': 'callback', 'value': {'action': 'terminal_peek_page',
                            'report_id': report_id, 'page': target}}]})
    actions.append({'tag': 'button', 'text': {'tag': 'plain_text', 'content': '重新拉取'},
                    'type': 'primary', 'behaviors': [{'type': 'callback', 'value': {'action': 'terminal_peek_refresh', 'report_id': report_id}}]})
    title = str(report.get('label') or '终端任务状态')
    return {'schema': '2.0', 'config': {'update_multi': True,
            'summary': {'content': f'{title} · GPU占用'}},
            'header': {'title': {'tag': 'plain_text', 'content': title},
                       'subtitle': {'tag': 'plain_text', 'content': 'GPU 占用'}},
            'body': {'elements': [
                {'tag': 'markdown', 'content': pages[page]},
                {'tag': 'column_set', 'columns': [{'tag': 'column', 'width': 'weighted', 'weight': 1,
                  'elements': [button]} for button in actions]},
            ]}}
