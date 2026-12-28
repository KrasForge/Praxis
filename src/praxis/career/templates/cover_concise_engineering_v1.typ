// Cover letter. All text comes in as strings from data.json and is never evaluated.
#let data = json("data.json")
#let me = data.identity
#set document(title: "Cover letter", author: me.name)
#set page(paper: "a4", margin: (x: 24mm, y: 22mm))
#set text(font: "Libertinus Serif", size: 11pt, lang: data.document.lang, hyphenate: false)
#set par(justify: false, leading: 0.65em, spacing: 1.1em)

#text(size: 14pt, weight: "bold", me.name) \
#me.contact.join("  |  ")
#for link-entry in me.links [ \ #link(link-entry.url, link-entry.label) ]
#v(14pt)
#par(text(data.document.salutation))
#for paragraph in data.document.paragraphs { par(text(paragraph)) }
#v(4pt)
#par(text(data.document.closing))
#v(6pt)
#me.name
