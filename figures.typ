#import "@preview/cetz:0.4.2"
#import "template.typ": accent, muted, tint, warm

#let node(draw, pos, size, body, name: none, fill: tint, stroke: 0.7pt + accent) = {
  let (x, y) = pos
  let (w, h) = size
  draw.rect((x - w / 2, y - h / 2), (x + w / 2, y + h / 2), name: name, fill: fill, stroke: stroke, radius: 0.08)
  draw.content((x, y), box(width: w * 1cm - 5pt, align(center, text(8.2pt, par(justify: false, leading: 0.45em, body)))))
}
#let tag(body) = box(fill: white, inset: 2pt, text(7.6pt, fill: muted, body))

#let components = cetz.canvas({
  import cetz.draw
  let arrow = (end: ">", fill: accent, scale: 0.7)
  let green = rgb("#eaf4ea")
  let grey = luma(245)

  draw.rect((-2.1, -1.0), (2.1, 6.5), stroke: (paint: luma(170), thickness: 0.6pt, dash: "dashed"), radius: 0.1)
  draw.content((0, 6.15), text(8.4pt, weight: "bold", fill: muted)[Each vendor])
  node(draw, (0, 5.2), (3.5, 1.05), [*Root CA* \ offline], name: "root")
  node(draw, (0, 2.9), (3.5, 1.05), [*Issuing CA* \ key in KMS or HSM], name: "iss")
  node(draw, (0, 0.2), (3.5, 1.3), [*VISI server* \ server certificate \ and signing key], name: "srv")
  draw.line("root", "iss", mark: arrow, stroke: accent)
  draw.content((0, 4.05), tag[signs])
  draw.line("iss", "srv", mark: arrow, stroke: accent)
  draw.content((0, 1.65), tag[signs])

  node(draw, (6.2, 4.05), (4.0, 2.4), [*Trust repository* \ (DigiGO) \ \ roots: approved by people \ CRLs: checked by machine], name: "repo", fill: green, stroke: 0.7pt + rgb("#4a7a4a"))
  draw.line("root.east", (4.2, 4.9), mark: arrow, stroke: accent)
  draw.content((2.95, 5.28), tag[root, once])
  draw.line("iss.east", (4.2, 3.4), mark: arrow, stroke: accent)
  draw.content((2.95, 3.5), tag[CRL, weekly])

  node(draw, (6.2, -2.6), (4.0, 1.3), [*Timestamp service* \ external and qualified; \ sees only a hash], name: "tsa", fill: warm, stroke: 0.7pt + rgb("#a87a2a"))
  draw.line((1.0, -0.45), (1.0, -2.6), "tsa.west", mark: (start: ">", end: ">", fill: accent, scale: 0.7), stroke: accent)
  draw.content((2.5, -2.6), tag[timestamp])

  node(draw, (12.0, 0.2), (3.4, 1.3), [*Receiving server* \ of another vendor], name: "rcv", fill: grey, stroke: 0.7pt + luma(110))
  draw.line("srv.east", "rcv.west", mark: arrow, stroke: 1.3pt + accent)
  draw.content((6.2, 0.2), tag[signed and timestamped message])
  draw.line((8.2, 4.05), (12.0, 4.05), "rcv.north", mark: arrow, stroke: accent)
  draw.content((10.3, 4.05), tag[roots and CRLs, daily])

  node(draw, (12.0, -2.6), (3.4, 1.3), [*Archive* \ adds archive timestamps], name: "arc", fill: grey, stroke: 0.7pt + luma(110))
  draw.line("rcv", "arc", mark: arrow, stroke: accent)
  draw.line("arc.west", "tsa.east", mark: (start: ">", end: ">", fill: accent, scale: 0.7), stroke: accent)
})

#let layers = {
  let layer(fill, label, body) = block(width: 100%, fill: fill, stroke: 0.6pt + luma(130), radius: 2pt, inset: 7pt, spacing: 0pt, {
    body
    if body != none { v(5pt) }
    set text(8.4pt)
    set par(justify: false)
    label
  })
  block(width: 88%, layer(rgb("#e7dcc6"), [*Archive timestamp 2* — made before the certificate of archive timestamp 1 expires],
    layer(rgb("#f3ead8"), [*Archive timestamp 1* — proves that everything inside existed while all certificates were valid],
      layer(rgb("#dfe9f3"), [*Validation data* — certificates and CRLs],
        layer(rgb("#eef3f8"), [*Signature timestamp* — proves when the message signature existed],
          layer(white, [*VISI message and the sender's signature* — never changes], none))))))
}

#let lifetimes = cetz.canvas({
  import cetz.draw
  let x(year) = (year - 2027) * 0.62
  let bar(y, from, to, label, fill) = {
    draw.rect((x(from), y - 0.2), (x(to), y + 0.2), fill: fill, stroke: 0.5pt + luma(110))
    draw.content((-0.25, y), anchor: "east", text(8.2pt, label))
  }
  for year in range(2027, 2048, step: 2) {
    draw.line((x(year), -0.45), (x(year), 5.05), stroke: 0.3pt + luma(215))
    draw.content((x(year), -0.72), text(7.4pt, fill: muted, str(year)))
  }
  let blue = rgb("#a9c3dc")
  let sand = rgb("#e6cf9f")
  bar(4.7, 2027, 2047, [Root CA], blue)
  bar(4.0, 2027, 2037, [Issuing CA], blue)
  bar(3.3, 2027, 2028, [Server certificate], blue)
  bar(2.4, 2027.2, 2028.7, [Signature timestamp], sand)
  bar(1.7, 2027.6, 2034.6, [Archive timestamp 1], sand)
  bar(1.0, 2028.4, 2036, [Archive timestamp 2], sand)
  bar(0.3, 2035, 2044, [Archive timestamp 3], sand)
  draw.line((x(2027.2), -0.45), (x(2027.2), 5.05), stroke: 1pt + rgb("#b03a2e"))
  draw.content((x(2027.2) + 0.12, 5.3), anchor: "west", text(8pt, fill: rgb("#b03a2e"))[message signed])
})
