"""Layout a compact, editable Word review from the same display rows as the offline HTML."""
from collections import Counter, defaultdict
from io import BytesIO
import json
import sys

from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH as Align
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, Inches, Mm, RGBColor

INK='192C40'
NAVY='294960'
MUTED='485D70'
COLOR={'危急':'AA1933','高危':'AC460C','中危':'866009','低危':'166859','未定级':'576778',
       '错误':'694393','警告':'805608','提示':'405F80'}
SCALE=['危急','高危','中危','低危','未定级']
LEVEL=['错误','警告','提示']


def element(name, **kwargs):
    el=OxmlElement('w:'+name)
    for key,value in kwargs.items():
        el.set(qn('w:'+key),str(value))
    return el


def font(obj,size,color=INK,bold=False):
    obj.font.name='Times New Roman'
    obj.font.size=Pt(size)
    obj.font.color.rgb=RGBColor.from_string(color)
    obj.font.bold=bold
    fonts=obj._element.get_or_add_rPr().rFonts
    for key in list(fonts.attrib):
        if 'theme' in key.lower():
            del fonts.attrib[key]
    fonts.set(qn('w:eastAsia'),'Microsoft YaHei')


def words(para,value,size=11,color=INK,bold=False):
    run=para.add_run(str(value))
    font(run,size,color,bold)
    return run


def init_doc(document_title='安全审查表'):
    doc=Document()
    section=doc.sections[0]
    section.page_width=Inches(8.5)
    section.page_height=Inches(11)
    section.left_margin=section.right_margin=section.top_margin=section.bottom_margin=Inches(1)
    section.footer_distance=Inches(.5)
    for name,size in [('Normal',12),('Title',18),('Heading 1',15),('Heading 2',13)]:
        style=doc.styles[name]
        font(style,size,'000000',name!='Normal')
        pf=style.paragraph_format
        pf.space_after=Pt(6)
        pf.space_before=Pt(12 if name.startswith('Heading') else 0)
        pf.line_spacing=1.1
        for border in style.element.xpath('./w:pPr/w:pBdr'):
            border.getparent().remove(border)
    footer=section.footer.paragraphs[0]
    footer.alignment=Align.CENTER
    words(footer,'Source Guard    '+document_title+'      ',9,MUTED)
    footer._p.append(element('fldSimple',instr='PAGE'))
    doc.core_properties.author='Source Guard'
    doc.core_properties.title=document_title
    doc.core_properties.comments=''
    return doc


def note(doc,text,*,strong=False):
    p=doc.add_paragraph()
    p.paragraph_format.space_before=Pt(5)
    words(p,text,11 if strong else 10,INK if strong else MUTED,strong)
    return p


def title(doc,text,*,page=False,first=False):
    p=doc.add_paragraph(style='Title' if first else 'Heading 1')
    if page:
        p.paragraph_format.page_break_before=True
        p.paragraph_format.space_before=Pt(0)
    p.paragraph_format.keep_with_next=True
    words(p,text,18 if first else 15,'000000',True)


def table(doc,headers,values,widths,*,nums=(),emph=(),pad=62,size=10.5,line_height=None):
    """Use real column widths, repeating headers and unsplit short rows."""
    if not values:
        return
    section=doc.sections[0]
    assert Pt(sum(widths))<=section.page_width-section.left_margin-section.right_margin+Pt(.1)
    t=doc.add_table(rows=0,cols=len(widths))
    t.alignment=WD_TABLE_ALIGNMENT.CENTER
    t.autofit=False
    for col,width in zip(t.columns,widths):
        col.width=Pt(width)
    pr=t._tbl.tblPr
    borders=element('tblBorders')
    for edge in ('top','bottom','insideH','left','right','insideV'):
        borders.append(element(edge,val='single',sz=4,color='D9D9D9'))
    pr.append(borders)
    margins=element('tblCellMar')
    for key,v in [('left',90),('right',90),('top',pad),('bottom',pad)]:
        margins.append(element(key,w=v,type='dxa'))
    pr.append(margins)
    for n,record in enumerate([headers,*values]):
        row=t.add_row()
        tr=row._tr.get_or_add_trPr()
        if n==0:
            tr.append(element('tblHeader'))
        tr.append(element('cantSplit'))
        for k,(cell,value) in enumerate(zip(row.cells,record)):
            cell.width=Pt(widths[k])
            cell.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.CENTER
            p=cell.paragraphs[0]
            p.alignment=Align.RIGHT if k in nums else Align.LEFT
            pf=p.paragraph_format
            pf.space_before=pf.space_after=Pt(0)
            pf.line_spacing=Pt(line_height) if line_height else 1.06
            pf.keep_with_next=n==0
            fill=NAVY if not n else ('F3F6F9' if n%2==0 else 'FFFFFF')
            color=COLOR.get(value,INK)
            if k in emph and n and value not in (0,'—','0'):
                color=COLOR.get(headers[k],color)
            bold=not n or value in COLOR or (k in emph and n and value not in (0,'—','0'))
            if n and value in ('—',0):
                color='81909C'
            cell._tc.get_or_add_tcPr().append(element('shd',fill=fill))
            if isinstance(value,tuple):
                label,detail=value
                words(p,label,size,INK,True)
                words(p,'\n'+detail,9,MUTED)
            else:
                words(p,value,10 if n==0 else size,'FFFFFF' if n==0 else color,bold)


def groups(items,*fields):
    out=defaultdict(list)
    for item in items:
        out[tuple(item[k] for k in fields)].append(item)
    return out


def metadata(doc,m,p):
    title(doc,p['name']+' 安全审查表',first=True)
    meta=[m['date'],p['branch'],p['commit'],m['mode']]
    if p['dbDate']:
        meta.append('漏洞库 '+p['dbDate'])
    note(doc,'    '.join(s for s in meta if s))
    if not p['complete']:
        note(doc,'检查不完整。'+'。'.join(p['issues'])+'。',strong=True)
    if p['stale']:
        note(doc,'本次检查使用的漏洞库已过期。',strong=True)


def summary(doc,rows,source,has_trivy):
    if has_trivy:
        counts=Counter(r['label'] for r in rows)
        title(doc,'风险分布')
        headers=['类型',*SCALE,'合计']
        data=[]
        for category in ['依赖漏洞','配置风险','疑似凭据']:
            part=Counter(r['label'] for r in rows if r['kind']==category)
            data.append([category,*[part[k] for k in SCALE],sum(part.values())])
        data.append(['合计',*[counts[k] for k in SCALE],len(rows)])
        table(doc,headers,data,[110,58,58,58,58,68,58],nums=range(1,7),emph=(1,2),pad=79)
    if source:
        c=Counter(r['label'] for r in source)
        note(doc,'源码复核共 '+str(len(source))+' 条（'+'，'.join(
            k+' '+str(c[k]) for k in LEVEL if c[k])+'），与 Trivy 风险分开统计。'
            if has_trivy else '源码规则共 '+str(len(source))+' 条，需结合调用场景复核。')
    elif not rows:
        note(doc,'本次没有可列出的命中记录。请结合检查状态判断覆盖范围。')


def urgent(doc,rows):
    critical=[r for r in rows if r['rank']=='critical']
    high=[r for r in rows if r['rank']=='high']
    if critical:
        title(doc,'危急项（'+str(len(critical))+' 条）')
        deps=[r for r in critical if r['kind']=='依赖漏洞']
        if deps:
            paths=list(dict.fromkeys(r['location'] for r in deps))
            if len(paths)==1:
                note(doc,'依赖清单为 '+paths[0]+'。同一组件涉及多条公告时，需一并核对修复版本。')
            table(doc,['编号','组件及当前版本','安全公告','公告列出的修复版本'],
                  [[r['idx'],r['title']+'\n'+(r['installed'] or '版本未提供')+
                    ('\n'+r['location'] if len(paths)>1 else ''),r['rule'],r['fixed'] or '未提供'] for r in deps],
                  [37,141,119,171],nums=(0,),pad=89)
        other=[r for r in critical if r not in deps]
        table(doc,['编号','检查项','位置','规则'],
              [[r['idx'],r['title'],r['location'],r['rule']] for r in other],[37,159,160,112],nums=(0,))
    if high:
        title(doc,'高危项（'+str(len(high))+' 条）')
        counts=Counter(r['kind'] for r in high)
        parts=[k+' '+str(v)+' 条' for k,v in counts.items()]
        packages={r['title'] for r in high if r['kind']=='依赖漏洞'}
        note(doc,'，'.join(parts)+'。'+('其中依赖涉及 '+str(len(packages))+' 个组件。' if packages else ''))
        for r in [r for r in high if r['kind']!='依赖漏洞'][:2]:
            note(doc,r['location']+'    '+r['title']+'。'+r['fix'])
    note(doc,'在同目录的 report.html 中可按表内编号、文件或公告查看位置、处理建议和复验方法。')


def high_dependencies(doc,deps,*,page):
    high=[r for r in deps if r['rank']=='high']
    if not high:
        return False
    title(doc,'高危依赖清单',page=page)
    grouped=groups(high,'location','title','installed')
    note(doc,'按清单、组件和当前版本归并。共 '+str(len(high))+' 条记录，优先列出涉及公告较多的组件。')
    for path in dict.fromkeys(r['location'] for r in high):
        doc.add_heading(path,2)
        data=[]
        for (loc,pkg,ver),part in sorted(grouped.items(),key=lambda pair:-len(pair[1])):
            if loc!=path:
                continue
            ids=[r['rule'] for r in part]
            lines=[]
            for code in ids:
                if lines and len(lines[-1])+len(code)<=31:
                    lines[-1]+='，'+code
                else:
                    lines.append(code)
            data.append([pkg,ver or '—',len(part),'\n'.join(lines)])
        table(doc,['组件','当前版本','条数','安全公告'],data,[134,65,38,231],nums=(2,),pad=65,size=10)
    note(doc,'修复版本可能分属不同的版本分支。按项目使用的分支核对每条公告，升级后确认锁文件中的实际版本，再做功能回归。')
    return True


def remainder(doc,rows,*,page):
    rest=[r for r in rows if r['rank'] not in ('critical','high') and r['kind']=='依赖漏洞']
    other=[r for r in rows if r['kind']!='依赖漏洞' and r['rank']!='critical']
    if rest:
        title(doc,'中危、低危与未定级依赖',page=page)
        note(doc,'共 '+str(len(rest))+' 条。未定级表示原报告没有给出严重程度，需单独判断。')
        data=[]
        for (pkg,ver),part in groups(rest,'title','installed').items():
            c=Counter(r['label'] for r in part)
            data.append([pkg,ver or '—',c['中危'],c['低危'],c['未定级'],len(part)])
        data.sort(key=lambda x:(-x[2],-x[3],-x[4],x[0]))
        table(doc,['组件','当前版本','中危','低危','未定级','合计'],data,
              [172,79,50,50,65,52],nums=(2,3,4,5),emph=(2,),pad=40,size=10)
    if other:
        title(doc,'配置与疑似凭据',page=page and not rest)
        data=[[r['idx'],r['label'],r['title'],r['location'],r['rule']] for r in other]
        table(doc,['编号','级别','检查项','位置','规则'],data,[36,46,174,130,82],nums=(0,),pad=50,size=10)
        if any(r['kind']=='疑似凭据' for r in other):
            note(doc,'疑似凭据只列位置和规则。若属有效凭据，请撤销或轮换，并确认旧凭据失效。')
    return bool(rest or other)


def sources(doc,src,*,page):
    if not src:
        return
    title(doc,'源码复核清单',page=page)
    note(doc,'按原级别、类别和检查项归并。同一文件的不同位置分别计数，合计 '+str(len(src))+' 条。')
    for level in LEVEL:
        items=[r for r in src if r['label']==level]
        if not items:
            continue
        doc.add_heading(level+'级（'+str(len(items))+' 条）',2)
        data=[]
        for (kind,text),part in groups(items,'kind','title').items():
            data.append([kind,text,len({r['rule'] for r in part}),len(part)])
        data.sort(key=lambda x:-x[3])
        table(doc,['类别','复核内容','规则数','记录数'],data,[107,247,57,57],nums=(2,3),pad=68)
    note(doc,'同一条规则可能在多处命中。请逐处确认触发条件、现有保护措施和实际影响。')


def checklist(doc,project,*,page=False,standalone=False):
    review=project.get('checklist')
    if not review or (not review.get('items') and review.get('version')!=2):
        return
    items=review['items']
    title(doc,'业务风险核对清单',page=page,first=standalone)
    source={'config':'已指定类型','auto':'根据名称推断','fallback':'类型待确认'}.get(review.get('source'),'')
    info='    '.join(filter(None,[project['name'],review['label'],source]))
    if standalone:
        info+='      负责人 __________    验证记录 __________'
    note(doc,info).paragraph_format.keep_with_next=True
    if review.get('version')==2:
        scope='仅在本地识别项目功能，未运行漏洞扫描。' if standalone else '清单供人工核对，不计入扫描命中数。'
        note(doc,review['summary']+'  '+scope).paragraph_format.keep_with_next=True
        note(doc,review['notice']).paragraph_format.keep_with_next=bool(items)
        data=[[(r['title'],r['id']),(r['applicability'],r['reason']),r['verify'],r['owner'],r['status']]
              for r in items]
        table(doc,['风险项与编号','适用性与依据','核对内容（'+project['name']+'）','责任方','核对进度'],
          data,[81,103,210 if standalone else 164,60,60],pad=40,size=10,line_height=13)
        return
    detail='以下 '+str(len(items))+' 项由责任方结合业务核实，'+('生成时未运行扫描。' if standalone else '不计入扫描命中数。')
    note(doc,detail).paragraph_format.keep_with_next=True
    data=[[r['id'],r['title'],r['verify'],r['owner'],r['status']] for r in items]
    column='核对内容（'+project['name']+'）' if standalone else '核对内容'
    table(doc,['编号','风险类型',column,'责任方','状态'],data,[64,81,206,61,56],pad=50,size=10,line_height=13.5)


def build(m):
    standalone=m.get('checklistOnly',False)
    document_title='业务风险核对清单' if standalone else '安全审查表'
    doc=init_doc(document_title)
    if standalone:
        section=doc.sections[0]
        section.page_width,section.page_height=Mm(210),Mm(297)
        width=514 if any((p.get('checklist') or {}).get('version')==2 for p in m['projects']) else 468
        section.left_margin=section.right_margin=(section.page_width-Pt(width))//2
        section.top_margin=section.bottom_margin=Mm(18)
    by_project=None if standalone else groups(m['rows'],'project')
    for n,p in enumerate(m['projects']):
        if n:
            doc.add_page_break()
        if standalone:
            checklist(doc,p,standalone=True)
            continue
        metadata(doc,m,p)
        all_rows=by_project[p['name'],]
        tri=[r for r in all_rows if r['source']=='Trivy']
        src=[r for r in all_rows if r['source']=='源码规则']
        summary(doc,tri,src,p['hasTrivy'])
        if tri:
            urgent(doc,tri)
        long=len(tri)>15
        high_dependencies(doc,[r for r in tri if r['kind']=='依赖漏洞'],page=long)
        remainder(doc,tri,page=long)
        sources(doc,src,page=bool(tri and (long or len(src)>15)))
        note(doc,'    '.join(filter(None,[m['engine'],'Trivy '+p['engine'] if p['engine'] else '',
                                         '规则快照 '+m['version']])))
        checklist(doc,p,page=bool(all_rows))
    if not m['projects']:
        title(doc,document_title,first=True)
        note(doc,'未提供项目。' if standalone else '未提供项目检查结果，无法判断覆盖范围。')
    stream=BytesIO()
    doc.save(stream)
    return stream.getvalue()


if __name__=='__main__':
    sys.stdout.buffer.write(build(json.load(sys.stdin.buffer)))
