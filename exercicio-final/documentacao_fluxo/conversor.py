from markdown_pdf import MarkdownPdf, Section

md_file = "documentacao_scanner.md"
pdf_file = "documentacao_scanner.pdf"

pdf = MarkdownPdf(toc_level=3)

with open(md_file, 'r', encoding='utf-8') as f:
    content = f.read()

pdf.add_section(Section(content))

pdf.save(pdf_file)
print(f"PDF gerado: {pdf_file}")
