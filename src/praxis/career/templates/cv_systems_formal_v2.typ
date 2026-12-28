// CV, one column, so that a machine reads it in the order in which it is printed. All text comes in as strings
// from data.json and is never evaluated.
#let data = json("data.json")
#let me = data.identity
#set document(title: "CV", author: me.name)
#set page(paper: "a4", margin: (x: 18mm, y: 16mm))
#set text(font: "Libertinus Serif", size: 10pt, lang: data.document.lang, hyphenate: false)
#set par(justify: false, leading: 0.55em)
#set list(marker: [•], indent: 2pt, body-indent: 5pt, spacing: 0.55em)

#align(center)[
  #text(size: 17pt, weight: "bold", me.name) \
  #me.contact.join("  |  ")
  #for link-entry in me.links [ \ #link(link-entry.url, link-entry.label) ]
]
#for block-entry in data.document.blocks {
  v(5pt)
  block(sticky: true, below: 5pt, stroke: (bottom: 0.5pt), inset: (bottom: 2.5pt), width: 100%, text(size: 11.5pt, weight: "bold", block-entry.heading))
  for entry in block-entry.entries {
    let head = (
      if entry.title != "" { strong(entry.title) },
      if entry.organization != "" { entry.organization },
      if entry.dates != "" { emph(entry.dates) },
    ).filter(part => part != none)
    if head.len() > 0 { block(sticky: true, above: 7pt, below: 4pt, head.join([ #sym.space.en ])) }
    list(..entry.bullets.map(bullet => text(bullet)))
  }
}
