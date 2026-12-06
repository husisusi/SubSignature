/**
 * template-rules.js - "hide when empty" helpers for the Template Editor.
 *
 *   TemplateRules.check(html, keys)        -> [{key, count}] placeholders without a rule
 *   TemplateRules.fix(html, key)           -> {html, mode} first unprotected use of {{KEY}} gets a rule
 *   TemplateRules.wrapSelection(editor, key) -> '' or an error code
 *   TemplateRules.ruleOnBlock(editor, key)   -> '' or an error code
 *   TemplateRules.removeRule(editor)         -> '' or an error code
 *
 * Rules are the two forms rendered by applyTemplateSections() on the server and
 * SafeHtml.fill() in the browser: text sections {{#KEY}}...{{/KEY}} and the
 * attribute data-if-filled="KEY" on a whole element (table row, paragraph, ...).
 * Everything here only edits the template in the editor; nothing is sent anywhere.
 */
(function (global) {
    'use strict';

    var BLOCK_TAGS = 'p|div|td|th|tr|li|ul|ol|table|tbody|thead|tfoot|h[1-6]|body|blockquote';
    var VOID = ['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr'];

    function baseKey(name) {
        return name.replace(/_CLEAN$/, '');
    }

    // [start, end) ranges of the template in which {{KEY}} already has a rule.
    function protectedRanges(html, key) {
        var ranges = [];
        var sec = new RegExp('\\{\\{[#^]' + key + '\\}\\}[\\s\\S]*?\\{\\{\\/' + key + '\\}\\}', 'g');
        var m;
        while ((m = sec.exec(html)) !== null) {
            ranges.push([m.index, m.index + m[0].length]);
        }
        var attr = /<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*?\sdata-if-(?:filled|empty)\s*=\s*"([A-Z_ ]+)"[^>]*>/g;
        while ((m = attr.exec(html)) !== null) {
            if (m[2].split(' ').indexOf(key) === -1) continue;
            var end = m.index + m[0].length;
            if (VOID.indexOf(m[1].toLowerCase()) === -1 && global.SafeHtml && global.SafeHtml.matchingEndTag) {
                var close = global.SafeHtml.matchingEndTag(html, m[1].toLowerCase(), end);
                if (close !== -1) end = close;
            }
            ranges.push([m.index, end]);
        }
        return ranges;
    }

    // Positions of {{KEY}} / {{KEY_CLEAN}} in text (not inside a tag) without a rule.
    function unprotected(html, key) {
        var ranges = protectedRanges(html, key);
        var out = [];
        var re = new RegExp('<[^>]*>|\\{\\{' + key + '(?:_CLEAN)?\\}\\}', 'g');
        var m;
        while ((m = re.exec(html)) !== null) {
            if (m[0].charAt(0) === '<') continue;          // inside a tag (e.g. href="tel:{{PHONE_CLEAN}}")
            var i = m.index;
            var inside = ranges.some(function (r) { return i >= r[0] && i < r[1]; });
            if (!inside) out.push({ index: i, length: m[0].length });
        }
        return out;
    }

    function check(html, keys) {
        var result = [];
        keys.forEach(function (key) {
            var n = unprotected(html, key).length;
            if (n > 0) result.push({ key: key, count: n });
        });
        return result;
    }

    function lastMatchEnd(re, text) {
        var m, end = -1;
        re.lastIndex = 0;
        while ((m = re.exec(text)) !== null) end = m.index + m[0].length;
        return end;
    }

    // True when every tag opened inside the segment is closed inside it, and vice versa.
    function balanced(segment) {
        var stack = [];
        var re = /<(\/?)([a-zA-Z][a-zA-Z0-9]*)\b[^>]*?(\/?)>/g;
        var m;
        while ((m = re.exec(segment)) !== null) {
            var name = m[2].toLowerCase();
            if (VOID.indexOf(name) !== -1 || m[3] === '/') continue;
            if (m[1] === '/') {
                if (stack.pop() !== name) return false;
            } else {
                stack.push(name);
            }
        }
        return stack.length === 0;
    }

    function otherPlaceholders(segment, key) {
        var re = /\{\{([A-Z_]{1,20})\}\}/g, m;
        while ((m = re.exec(segment)) !== null) {
            if (baseKey(m[1]) !== key) return true;
        }
        return false;
    }

    function addAttribute(html, tagStart, key) {
        var tagEnd = html.indexOf('>', tagStart);
        var tag = html.slice(tagStart, tagEnd + 1);
        var name = (tag.match(/^<([a-zA-Z][a-zA-Z0-9]*)/) || [])[1];
        if (!name) return null;
        var cleaned = tag.replace(/\s+data-if-(?:filled|empty)\s*=\s*"[^"]*"/g, '');
        var withAttr = '<' + name + ' data-if-filled="' + key + '"' + cleaned.slice(1 + name.length);
        return html.slice(0, tagStart) + withAttr + html.slice(tagEnd + 1);
    }

    /**
     * Gives the first unprotected {{KEY}} a rule:
     *  - "row":   it is the only field of a table row -> data-if-filled on the <tr>
     *  - "block": it fills a whole paragraph / div / list item -> data-if-filled on it
     *  - "line":  the line (up to <br> or the block border, <br> included) -> {{#KEY}}..{{/KEY}}
     *  - "near":  only the text right before it and the placeholder (other fields on the same line)
     */
    function fix(html, key) {
        var hits = unprotected(html, key);
        if (!hits.length) return { html: html, mode: 'none' };
        var hit = hits[0];
        var i = hit.index, after = i + hit.length;
        var before = html.slice(0, i), rest = html.slice(after);

        // Line borders: <br> or a block tag.
        var startCandidates = [
            lastMatchEnd(/<br\b[^>]*>/gi, before),
            lastMatchEnd(new RegExp('<\\/?(?:' + BLOCK_TAGS + ')\\b[^>]*>', 'gi'), before)
        ];
        var lineStart = Math.max(0, Math.max.apply(null, startCandidates));
        var br = /<br\b[^>]*>/i.exec(rest);
        var block = new RegExp('<\\/?(?:' + BLOCK_TAGS + ')\\b[^>]*>', 'i').exec(rest);
        var lineEnd;
        if (br && (!block || br.index < block.index)) {
            lineEnd = after + br.index + br[0].length;
        } else {
            lineEnd = block ? after + block.index : html.length;
        }
        var segment = html.slice(lineStart, lineEnd);

        if (!otherPlaceholders(segment, key) && balanced(segment)) {
            // Whole table row / whole block?
            var opener = new RegExp('<(' + BLOCK_TAGS + ')\\b[^>]*>\\s*$', 'i').exec(html.slice(0, lineStart));
            if (opener && global.SafeHtml && global.SafeHtml.matchingEndTag) {
                var tag = opener[1].toLowerCase();
                var openAt = lineStart - opener[0].length + opener[0].search(/</);
                var closeEnd = global.SafeHtml.matchingEndTag(html, tag, lineStart);
                var closeStart = closeEnd === -1 ? -1 : html.lastIndexOf('<', closeEnd - 1);
                var wholeBlock = closeStart !== -1 && html.slice(lineEnd, closeStart).trim() === '';
                if (wholeBlock && (tag === 'td' || tag === 'th')) {
                    // Label may sit in another cell: take the whole row if it has no other fields.
                    var trOpen = html.slice(0, openAt).search(/<tr\b[^>]*>(?![\s\S]*<tr\b)/i);
                    if (trOpen !== -1) {
                        var trClose = global.SafeHtml.matchingEndTag(html, 'tr', html.indexOf('>', trOpen) + 1);
                        if (trClose !== -1 && trClose > closeEnd && !otherPlaceholders(html.slice(trOpen, trClose), key)) {
                            var r = addAttribute(html, trOpen, key);
                            if (r) return { html: r, mode: 'row' };
                        }
                    }
                } else if (wholeBlock && /^(p|div|li|h[1-6])$/.test(tag)) {
                    var b = addAttribute(html, openAt, key);
                    if (b) return { html: b, mode: 'block' };
                }
            }
            return {
                html: html.slice(0, lineStart) + '{{#' + key + '}}' + segment + '{{/' + key + '}}' + html.slice(lineEnd),
                mode: 'line'
            };
        }

        // Other fields on the same line: only the text right before the placeholder.
        var nearStart = Math.max(before.lastIndexOf('>') + 1, lastMatchEnd(/\{\{[A-Z_]{1,20}\}\}/g, before), lineStart);
        var nearEnd = after;
        var brNext = /^\s*<br\b[^>]*>/i.exec(rest);
        if (brNext && !otherPlaceholders(html.slice(nearStart, i), key)) nearEnd = after + brNext[0].length;
        return {
            html: html.slice(0, nearStart) + '{{#' + key + '}}' + html.slice(nearStart, nearEnd) + '{{/' + key + '}}' + html.slice(nearEnd),
            mode: 'near'
        };
    }

    // ---------------- WYSIWYG helpers (Jodit) ----------------

    function isInline(node) {
        return node && node.nodeType === 1 && /^(A|B|STRONG|I|EM|U|S|SPAN|FONT|SMALL|BIG|SUB|SUP|MARK|CODE)$/.test(node.nodeName);
    }

    function wrapSelection(editor, key) {
        var root = editor.editor;
        var sel = editor.ed.getSelection ? editor.ed.getSelection() : global.getSelection();
        if (!sel || !sel.rangeCount) return 'no_selection';
        var range = sel.getRangeAt(0);
        if (range.collapsed || !root.contains(range.commonAncestorContainer)) return 'no_selection';

        // Grow the selection over text nodes and inline elements (link, bold, ...) that
        // are selected up to their edge, so "Tel: <a>{{PHONE}}</a>" is wrapped as a whole.
        for (var g = 0; g < 50; g++) {
            var ec = range.endContainer;
            var len = ec.nodeType === 3 ? ec.length : ec.childNodes.length;
            if (ec !== root && range.endOffset === len && (ec.nodeType === 3 || isInline(ec))) {
                range.setEndAfter(ec);
                continue;
            }
            break;
        }
        for (var h = 0; h < 50; h++) {
            var sc = range.startContainer;
            if (sc !== root && range.startOffset === 0 && (sc.nodeType === 3 || isInline(sc))) {
                range.setStartBefore(sc);
                continue;
            }
            break;
        }

        // Both ends must lie in the same element, otherwise the markers would cut
        // through formatting (bold text, links, cells).
        if (range.startContainer !== range.endContainer && !(range.startContainer.nodeType === 3 && range.startContainer.parentNode === range.endContainer) && !(range.endContainer.nodeType === 3 && range.endContainer.parentNode === range.startContainer)) {
            var sp = range.startContainer.nodeType === 3 ? range.startContainer.parentNode : range.startContainer;
            var ep = range.endContainer.nodeType === 3 ? range.endContainer.parentNode : range.endContainer;
            if (sp !== ep) return 'crosses_formatting';
        }

        // A line break right after the selection goes with it (no empty line left behind).
        var endContainer = range.endContainer.nodeType === 3 ? range.endContainer.parentNode : range.endContainer;
        var next = range.endContainer.nodeType === 3 ? range.endContainer.nextSibling : endContainer.childNodes[range.endOffset];
        while (next && next.nodeType === 3 && next.nodeValue.trim() === '') next = next.nextSibling;
        if (next && next.nodeName === 'BR') range.setEndAfter(next);

        var doc = root.ownerDocument;
        var endR = range.cloneRange();
        endR.collapse(false);
        endR.insertNode(doc.createTextNode('{{/' + key + '}}'));
        var startR = range.cloneRange();
        startR.collapse(true);
        startR.insertNode(doc.createTextNode('{{#' + key + '}}'));
        return '';
    }

    function cursorElement(editor) {
        var root = editor.editor;
        var sel = editor.ed.getSelection ? editor.ed.getSelection() : global.getSelection();
        if (!sel || !sel.rangeCount) return null;
        var node = sel.getRangeAt(0).startContainer;
        if (!root.contains(node)) return null;
        return node.nodeType === 3 ? node.parentNode : node;
    }

    function ruleOnBlock(editor, key) {
        var root = editor.editor;
        var el = cursorElement(editor);
        if (!el) return 'no_selection';
        var block = el.closest('tr, li, p, div, h1, h2, h3, h4, h5, h6');
        if (!block || block === root || !root.contains(block)) return 'no_block';
        if (otherPlaceholders(block.outerHTML, key)) return 'other_fields';
        block.removeAttribute('data-if-empty');
        block.setAttribute('data-if-filled', key);
        return '';
    }

    function removeRule(editor) {
        var root = editor.editor;
        var el = cursorElement(editor);
        if (!el) return 'no_selection';
        var ruled = el.closest('[data-if-filled], [data-if-empty]');
        if (!ruled || !root.contains(ruled)) return 'no_rule';
        ruled.removeAttribute('data-if-filled');
        ruled.removeAttribute('data-if-empty');
        return '';
    }

    global.TemplateRules = {
        check: check,
        fix: fix,
        wrapSelection: wrapSelection,
        ruleOnBlock: ruleOnBlock,
        removeRule: removeRule
    };
})(window);
