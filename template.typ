// Layout of the proposal. Content lives in visi-signing.typ.

#let accent = rgb("#1f4e79")
#let muted = luma(90)
#let tint = rgb("#eef3f8")
#let warm = rgb("#fbf3e6")

#let spec(title: "", subtitle: "", meta: (), short: "", version: "", body) = {
  set document(title: title)
  set page(
    paper: "a4",
    margin: (x: 2.4cm, top: 2.6cm, bottom: 2.3cm),
    header: context if counter(page).get().first() > 1 {
      set text(8.5pt, fill: muted)
      grid(columns: (1fr, auto), short, version)
      v(-0.6em)
      line(length: 100%, stroke: 0.4pt + luma(190))
    },
    footer: context {
      set text(8.5pt, fill: muted)
      align(center, counter(page).display("1 / 1", both: true))
    },
  )
  set text(font: "Libertinus Serif", size: 10.5pt, lang: "en")
  set par(justify: true, leading: 0.62em, spacing: 0.95em)
  set heading(numbering: "1.1")
  show heading: set text(fill: accent)
  show heading: set par(justify: false)
  show heading.where(level: 1): it => { v(1.1em, weak: true); text(15pt, it); v(0.65em, weak: true) }
  show heading.where(level: 2): it => { v(1em, weak: true); text(11.8pt, it); v(0.55em, weak: true) }
  show heading.where(level: 3): it => { v(0.8em, weak: true); text(10.5pt, it); v(0.4em, weak: true) }
  set list(indent: 0.4em, spacing: 0.6em)
  set enum(indent: 0.4em, spacing: 0.6em)
  show raw: set text(font: "DejaVu Sans Mono", size: 8.2pt)
  show raw.where(block: true): it => block(
    width: 100%, fill: luma(247), stroke: 0.4pt + luma(215), inset: 9pt, radius: 2pt, breakable: false,
    { set par(justify: false, leading: 0.55em); it },
  )
  set table(stroke: none, inset: (x: 6pt, y: 5pt), align: left + top)
  show table: set text(9.2pt)
  show table: set par(justify: false)
  show figure.caption: set text(9pt, fill: muted)
  show figure.where(kind: table): set figure.caption(position: top)
  show link: set text(fill: accent)

  block(below: 1.6em, {
    set par(justify: false)
    text(9.5pt, fill: muted, tracking: 0.06em, upper("VISI open standard · proposal for discussion"))
    v(0.5em)
    text(23pt, weight: "bold", fill: accent, title)
    v(-0.5em)
    text(13pt, fill: muted, subtitle)
    v(0.7em)
    line(length: 100%, stroke: 0.8pt + accent)
    grid(columns: (7em, 1fr), row-gutter: 0.55em, ..meta.map(((k, v)) => (text(fill: muted, k), v)).flatten())
    line(length: 100%, stroke: 0.8pt + accent)
  })
  body
}

// A numbered requirement. The id is written by hand so that it stays stable in discussions.
#let req(id, body) = block(above: 0.85em, below: 0.95em, breakable: true, grid(
  columns: (4.6em, 1fr),
  text(8.6pt, weight: "bold", fill: accent, font: "DejaVu Sans Mono", id),
  body,
))

#let note(title, body) = block(width: 100%, fill: tint, inset: 10pt, radius: 2pt, breakable: false, {
  text(weight: "bold", fill: accent, title)
  linebreak()
  body
})

#let open(title, body) = block(width: 100%, fill: warm, inset: 10pt, radius: 2pt, breakable: false, {
  text(weight: "bold", fill: rgb("#8a5a00"), title)
  linebreak()
  body
})

// A table with a ruled header row.
#let sheet(columns: (), ..cells) = block(breakable: false, width: 100%, table(
  columns: columns,
  fill: (_, y) => if y == 0 { tint },
  table.hline(stroke: 0.7pt + accent),
  ..cells,
  table.hline(stroke: 0.7pt + accent),
))
#let head(..names) = table.header(..names.pos().map(n => strong(n)), table.hline(stroke: 0.4pt + accent))
