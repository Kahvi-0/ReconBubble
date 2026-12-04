// md_render.js — minimal Markdown renderer for operator-authored how-to boxes.
//
// No dependencies (the pentester machine is offline). Escape-first by
// construction: the whole input is HTML-escaped before any Markdown
// transform runs, so the output can never inject raw HTML (XSS-safe).
// Code spans and fenced blocks are pulled out as NUL placeholders first so
// their contents are never mangled by bold/italic/link passes.
//
// Supported subset (what the how-to editor needs):
//   headings  # .. #### (space required after the hashes)
//   code      ``` fenced blocks and `inline code`
//   emphasis  **bold** and *italic*
//   links     [text](https://...) — http(s) only
//   lists     - / * bullets and 1. / 1) numbered
//   text      remaining lines become space-joined <p> paragraphs
(function () {
  function esc(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  // Inline formatting. Input must already be HTML-escaped; code spans are
  // shielded via placeholders so formatting passes skip their contents.
  function inline(s) {
    const codes = [];
    s = s.replace(/`([^`]+)`/g, (m, code) => {
      codes.push(code);
      return '\u0000CODE' + (codes.length - 1) + '\u0000';
    });
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    s = s.replace(
      /\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
      '<a href="$2" target="_blank" rel="noreferrer">$1</a>'
    );
    s = s.replace(/\u0000CODE(\d+)\u0000/g, (m, i) => '<code>' + codes[+i] + '</code>');
    return s;
  }

  window.mdToHtml = function (src) {
    const text = String(src == null ? '' : src).replace(/\r\n?/g, '\n');
    if (!text.trim()) return '';

    // Pull fenced blocks out before escaping; remember their raw content.
    const fences = [];
    const work = text.replace(
      /^ {0,3}```[^\n]*\n([\s\S]*?)^ {0,3}```[ \t]*$/gm,
      (m, code) => {
        fences.push(String(code).replace(/\n$/, ''));
        return '\u0000FENCE' + (fences.length - 1) + '\u0000';
      }
    );

    const lines = esc(work).split('\n');
    const out = [];
    let listType = null;
    let para = [];

    const flushPara = () => {
      if (para.length) {
        out.push('<p>' + inline(para.join(' ')) + '</p>');
        para = [];
      }
    };
    const closeList = () => {
      if (listType) {
        out.push(listType === 'ul' ? '</ul>' : '</ol>');
        listType = null;
      }
    };

    for (const line of lines) {
      let m;
      if ((m = line.match(/^\u0000FENCE(\d+)\u0000$/))) {
        flushPara();
        closeList();
        out.push('<pre><code>' + esc(fences[+m[1]]) + '</code></pre>');
        continue;
      }
      if ((m = line.match(/^(#{1,4})\s+(.*)$/))) {
        flushPara();
        closeList();
        const lvl = m[1].length;
        out.push('<h' + lvl + '>' + inline(m[2]) + '</h' + lvl + '>');
        continue;
      }
      if ((m = line.match(/^ {0,3}[-*]\s+(.*)$/))) {
        flushPara();
        if (listType !== 'ul') {
          closeList();
          out.push('<ul>');
          listType = 'ul';
        }
        out.push('<li>' + inline(m[1]) + '</li>');
        continue;
      }
      if ((m = line.match(/^ {0,3}\d+[.)]\s+(.*)$/))) {
        flushPara();
        if (listType !== 'ol') {
          closeList();
          out.push('<ol>');
          listType = 'ol';
        }
        out.push('<li>' + inline(m[1]) + '</li>');
        continue;
      }
      if (!line.trim()) {
        flushPara();
        closeList();
        continue;
      }
      para.push(line.trim());
    }
    flushPara();
    closeList();
    return out.join('\n');
  };
})();
