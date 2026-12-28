// The paper scope of the Quaesitor design system: ink on white with one signal green. Newsreader for reading, Geist for
// names of things, Geist Mono for labels, dates and contact data. The values are those of quaesitor-tokens.css.
#let ink-900 = rgb("#0f1318")
#let ink-700 = rgb("#252c36")
#let ink-500 = rgb("#525d6a")
#let bone-300 = rgb("#cfccc0")
#let signal-600 = rgb("#1f9470")
#let signal-700 = rgb("#176f55")

#let display(size, body) = text(font: "Newsreader Display", weight: "bold", size: size, tracking: -0.015em, fill: ink-900, body)
#let ui(body, size: 9.5pt) = text(font: "Geist", weight: "semibold", size: size, fill: ink-900, body)
#let mono(body, size: 7.8pt, fill: ink-500) = text(font: "Geist Mono", size: size, fill: fill, body)

// Nothing of the name or the contact data is a heading or a table: a machine reads it line by line.
#let masthead(me) = {
  block(above: 0pt, below: 11pt, display(25pt, me.name))
  block(above: 0pt, below: 6pt, mono(me.contact.join("  ·  ")))
  if me.links.len() > 0 {
    block(above: 0pt, below: 6pt, mono(fill: signal-700, me.links.map(one => link(one.url, one.label)).join("  ·  ")))
  }
  block(above: 10pt, below: 0pt, line(length: 100%, stroke: 1.2pt + signal-600))
}
