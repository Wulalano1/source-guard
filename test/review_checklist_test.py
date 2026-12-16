"""In-memory Word output from synthetic display rows only."""
import sys
import unittest
from io import BytesIO
from pathlib import Path

from docx import Document

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from review_docx import build


def project(name):
    return dict(name=name, branch='', commit='', dbDate='', complete=True, stale=False,
                hasTrivy=True, issues=[], engine='sample')


def render(projects, rows=()):
    model=dict(date='2026-12-16', mode='仅安全规则', version='sample', engine='sample',
               projects=projects, rows=rows)
    return Document(BytesIO(build(model)))


class WordChecklistTests(unittest.TestCase):
    def test_dynamic_scope_is_separate_from_manual_progress_and_scanner_totals(self):
        items=[dict(id='GEN-001',title='敏感信息',verify='核对日志',owner='前端',status='待核实',
                    applicability='确认适用',reason='通用核对项'),
               dict(id='OSS-001',title='上传对象归属',verify='核对对象归属',owner='前端',status='验证通过',
                    applicability='可能适用',reason='对象存储依赖声明')]
        review=dict(version=2,label='PC 前端',source='config',items=items,
                    summary='确认适用 1 项，可能适用 1 项，不适用 1 项。',notice='部分文件未能读取。',
                    excluded=[dict(id='URL-001',title='排除内容',applicability='不适用',reason='已排除')])
        entry={**project('合成项目'),'checklist':review}
        for standalone in [True,False]:
            with self.subTest(standalone=standalone):
                if standalone:
                    doc=Document(BytesIO(build(dict(checklistOnly=True,projects=[entry]))))
                else:
                    doc=render([entry])
                    self.assertEqual(doc.tables[0].rows[-1].cells[-1].text,'0')
                text='\n'.join(p.text for p in doc.paragraphs)
                self.assertIn(review['summary'],text)
                self.assertIn(review['notice'],text)
                if standalone:
                    for detail in ['未运行漏洞扫描','负责人','验证记录']:
                        self.assertIn(detail,text)
                else:
                    self.assertIn('不计入扫描命中数',text)
                rows=doc.tables[-1].rows
                self.assertEqual(len(rows),3)
                self.assertEqual([c.text for c in rows[0].cells],
                                 ['风险项与编号','适用性与依据','核对内容（合成项目）','责任方','核对进度'])
                self.assertEqual(rows[1].cells[1].text,'确认适用\n通用核对项')
                self.assertEqual([c.text for c in rows[2].cells],
                                 ['上传对象归属\nOSS-001','可能适用\n对象存储依赖声明','核对对象归属','前端','验证通过'])
                self.assertNotIn('排除内容',doc.element.body.xml)

    def test_dynamic_scope_notice_survives_an_empty_checklist(self):
        review=dict(version=2,label='通用服务',source='fallback',items=[],
                    summary='确认适用 0 项，可能适用 0 项，不适用 1 项。',notice='未读取到支持的源码。')
        doc=render([{**project('无源码'),'checklist':review}])
        self.assertEqual(len(doc.tables),1)
        self.assertIn(review['notice'],[p.text for p in doc.paragraphs])

    def test_standalone_needs_no_scanner_metadata(self):
        items=[dict(id='URL-001',title='跳转',verify='核对目标来源',owner='开发',status='待核实')]
        projects=[dict(name=name, checklist=dict(label='通用', source='fallback', items=items))
                  for name in ['甲项目','乙项目']]
        doc=Document(BytesIO(build(dict(checklistOnly=True,projects=projects))))
        self.assertEqual(doc.core_properties.title,'业务风险核对清单')
        self.assertEqual(len(doc.tables),2)
        self.assertEqual(len(doc.element.body.xpath('.//w:br[@w:type="page"]')),1)
        text='\n'.join(p.text for p in doc.paragraphs)
        for name in ['甲项目','乙项目','类型待确认','生成时未运行扫描']:
            self.assertIn(name,text)
        for unwanted in ['风险分布','命中记录','源码复核','规则快照','安全审查表']:
            self.assertNotIn(unwanted,text)

    def test_legacy_and_empty(self):
        for extra in ({}, {'checklist': None}, {'checklist': {'items': []}}):
            doc=render([{**project('旧报告'), **extra}])
            self.assertEqual(len(doc.tables), 1)
            self.assertNotIn('业务风险核对清单', [p.text for p in doc.paragraphs])

    def test_separate_by_project_with_and_without_findings(self):
        projects=[project('甲'), project('乙')]
        for p,key in zip(projects,['PC','PDA']):
            p['checklist']=dict(label=key, source='config', items=[
                dict(id=key+'-001', title='日志', verify='确认日志内容已脱敏', owner='开发', status='待核实')])
        doc=render(projects, [dict(project='甲', source='源码规则', label='警告',
                                   kind='示例', title='原有命中', rule='sample')])
        headings=[p for p in doc.paragraphs if p.text=='业务风险核对清单']
        self.assertEqual(len(headings), 2)
        self.assertTrue(headings[0].paragraph_format.page_break_before)
        summary,source,first,empty,second=doc.tables
        self.assertEqual(summary.rows[-1].cells[-1].text, '0')
        self.assertEqual(source.rows[-1].cells[-1].text, '1')
        self.assertEqual(empty.rows[-1].cells[-1].text, '0')
        for table,key in [(first,'PC'), (second,'PDA')]:
            self.assertEqual(len(table.rows), 2)
            self.assertEqual([c.text for c in table.rows[0].cells],['编号','风险类型','核对内容','责任方','状态'])
            self.assertEqual([c.text for c in table.rows[1].cells],
                             [key+'-001','日志','确认日志内容已脱敏','开发','待核实'])
            self.assertTrue(table.rows[0]._tr.xpath('./w:trPr/w:tblHeader'))
            self.assertTrue(table.rows[1]._tr.xpath('./w:trPr/w:cantSplit'))


if __name__=='__main__':
    unittest.main()
