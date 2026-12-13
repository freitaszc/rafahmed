"""Importação de participantes por CSV ou XLSX: leitura, validação, duplicidades e prévia.

Colunas aceitas (cabeçalho na primeira linha, sem diferença de maiúsculas e acentos):
  email (obrigatória), nome (opcional, só para conferência na prévia, não é gravado),
  unidade / setor / grupo / programa (opcional, deve existir na instituição).
Nenhum dado é gravado como conta: a confirmação gera convites individuais de uso único.
"""
import csv
import io
import re
import unicodedata

MAX_ROWS = 500
EMAIL = re.compile(r'^[^@\s,;<>]{1,64}@[A-Za-z0-9.-]{1,180}\.[A-Za-z]{2,24}$')
UNIT_COLUMNS = ('unidade', 'setor', 'grupo', 'programa')


class ImportError_(ValueError):
    pass


def _norm(text):
    text = unicodedata.normalize('NFKD', str(text or '')).encode('ascii', 'ignore').decode()
    return text.strip().lower().replace('-', '').replace('_', '').replace(' ', '')


def read_table(filename, data):
    name = (filename or '').lower()
    if name.endswith('.xlsx'):
        try:
            import openpyxl
        except ImportError:
            raise ImportError_('Leitura de XLSX indisponível neste servidor. Salve a planilha como CSV.') from None
        try:
            book = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        except Exception:
            raise ImportError_('Não foi possível ler a planilha XLSX.') from None
        sheet = book.worksheets[0]
        rows = []
        for row in sheet.iter_rows(values_only=True):
            rows.append(['' if v is None else str(v) for v in row])
            if len(rows) > MAX_ROWS + 1:
                break
        book.close()
        return rows
    if name.endswith('.csv') or name.endswith('.txt'):
        for encoding in ('utf-8-sig', 'cp1252'):
            try:
                text = data.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        delimiter = ';' if text.split('\n', 1)[0].count(';') >= text.split('\n', 1)[0].count(',') else ','
        return list(csv.reader(io.StringIO(text), delimiter=delimiter))
    raise ImportError_('Envie um arquivo .csv ou .xlsx.')


def parse(rows, units, existing_accounts, pending_invites):
    """units: {nome_normalizado: (id, nome)}; retorna lista de dicts com status 'ok' ou motivo."""
    rows = [r for r in rows if any(str(c).strip() for c in r)]
    if not rows:
        raise ImportError_('Arquivo vazio.')
    header = [_norm(c) for c in rows[0]]
    if 'email' not in header:
        raise ImportError_('Cabeçalho sem a coluna email.')
    body = rows[1:]
    if len(body) > MAX_ROWS:
        raise ImportError_(f'Máximo de {MAX_ROWS} linhas por importação.')
    col = {k: header.index(k) for k in ['email', 'nome'] + list(UNIT_COLUMNS) if k in header}
    seen = set()
    result = []
    for number, raw in enumerate(body, start=2):
        get = lambda k: str(raw[col[k]]).strip() if k in col and col[k] < len(raw) else ''  # noqa: E731
        email = get('email').lower()
        name = get('nome')[:100]
        unit_name = next((get(k) for k in UNIT_COLUMNS if get(k)), '')
        item = dict(line=number, email=email, name=name, unit=None, unit_name=unit_name, status='ok')
        if not EMAIL.match(email) or len(email) > 160:
            item['status'] = 'E-mail inválido'
        elif email in seen:
            item['status'] = 'Duplicado no arquivo'
        elif email in existing_accounts:
            item['status'] = 'Já possui acesso'
        elif email in pending_invites:
            item['status'] = 'Convite pendente'
        elif unit_name:
            match = units.get(_norm(unit_name))
            if not match:
                item['status'] = 'Unidade/setor/programa não cadastrado'
            else:
                item['unit'], item['unit_name'] = match
        seen.add(email)
        result.append(item)
    return result
