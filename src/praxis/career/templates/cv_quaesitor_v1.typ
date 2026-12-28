// CV in the Quaesitor design. One column, so that a machine reads it in the order in which it is printed. All text comes
// in as strings from data.json and is never evaluated.
#import "quaesitor.typ": *
#let data = json("data.json")
#let me = data.identity
#set document(title: "CV", author: me.name)
#set page(paper: "a4", margin: (x: 18mm, top: 15mm, bottom: 14mm))
#set text(font: "Newsreader", size: 10pt, lang: data.document.lang, hyphenate: false, fill: ink-700)
#set par(justify: false, leading: 0.56em)
#set list(marker: text(fill: signal-600)[•], indent: 0pt, body-indent: 6pt, spacing: 0.72em)

#masthead(me)
#for section in data.document.blocks {
  block(sticky: true, above: 15pt, below: 8pt, width: 100%, stroke: (bottom: 0.6pt + bone-300), inset: (bottom: 4pt),
    text(font: "Geist Mono", weight: "medium", size: 9pt, fill: signal-700, section.heading))
  for entry in section.entries {
    let plain = entry.organization == "" and entry.dates == ""
    if plain and section.kind == "skills" and entry.title != "" {
      // A line of the table of skills: the group, and what belongs to it.
      block(above: 6pt, below: 6pt, grid(columns: (33mm, 1fr), column-gutter: 4mm,
        ui(size: 8.8pt, entry.title), entry.bullets.map(one => text(one)).join(linebreak())))
    } else {
      let name = (
        if entry.title != "" { ui(entry.title) },
        if entry.organization != "" { text(font: "Geist", size: 9.5pt, fill: ink-500, entry.organization) },
      ).filter(one => one != none).join(h(7pt))
      if name != none or entry.dates != "" {
        block(sticky: true, above: 10pt, below: 6pt, grid(columns: (1fr, auto), column-gutter: 5mm, name, mono(entry.dates)))
      }
      if section.kind == "summary" { for one in entry.bullets { par(text(size: 10.4pt, one)) } } else { list(..entry.bullets.map(one => text(one))) }
    }
  }
}
