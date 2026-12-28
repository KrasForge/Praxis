// Cover letter in the Quaesitor design. All text comes in as strings from data.json and is never evaluated.
#import "quaesitor.typ": *
#let data = json("data.json")
#let me = data.identity
#set document(title: "Cover letter", author: me.name)
#set page(paper: "a4", margin: (x: 24mm, top: 18mm, bottom: 18mm))
#set text(font: "Newsreader", size: 11pt, lang: data.document.lang, hyphenate: false, fill: ink-700)
#set par(justify: false, leading: 0.68em, spacing: 1.15em)

#masthead(me)
#v(22pt)
#par(text(data.document.salutation))
#for paragraph in data.document.paragraphs { par(text(paragraph)) }
#v(4pt)
#par(text(data.document.closing))
#v(6pt)
#display(13pt, me.name)
