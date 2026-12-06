/**
 * copy-signature.js
 *
 * Copies a signature to the clipboard as formatted text (text/html together
 * with a text/plain variant), ready to be pasted into the signature settings
 * of Outlook, Outlook on the web or Gmail.
 *
 *   SubSigCopy.copySignature(html, button, texts)
 *     html    rendered signature HTML (it is sanitised again here)
 *     button  the button that was clicked (shows a short confirmation)
 *     texts   { ok: '...', failed: '...' } messages for the user
 *
 * Relative picture and link addresses ("img/logo.png") are made absolute
 * against this page's own address first, so the pasted signature still finds
 * its pictures. Nothing is fetched or sent anywhere: the data only goes to the
 * local clipboard.
 */
(function (global) {
    'use strict';

    var URL_ATTRS = ['src', 'href', 'background'];

    function absolutise(doc) {
        Array.prototype.forEach.call(doc.body.querySelectorAll('*'), function (el) {
            URL_ATTRS.forEach(function (name) {
                var value = el.getAttribute(name);
                if (value === null || value === '' || value.charAt(0) === '#') return;
                // Only relative addresses are touched; anything with a scheme stays as it is.
                if (/^[a-z][a-z0-9+.\-]*:/i.test(value.replace(/[\u0000- ]+/g, ''))) return;
                try {
                    var abs = new URL(value, document.baseURI);
                    if (abs.protocol === 'http:' || abs.protocol === 'https:') el.setAttribute(name, abs.href);
                } catch (e) { /* leave unparsable values unchanged */ }
            });
        });
    }

    function plainText(doc) {
        var clone = doc.body.cloneNode(true);
        Array.prototype.forEach.call(clone.querySelectorAll('br'), function (br) {
            br.parentNode.replaceChild(doc.createTextNode('\n'), br);
        });
        Array.prototype.forEach.call(clone.querySelectorAll('p,div,tr,li,table,h1,h2,h3,h4,h5,h6'), function (el) {
            el.appendChild(doc.createTextNode('\n'));
        });
        Array.prototype.forEach.call(clone.querySelectorAll('style'), function (el) { el.parentNode.removeChild(el); });
        return clone.textContent
            .replace(/[ \t ]+/g, ' ')
            .replace(/ *\n */g, '\n')
            .replace(/\n{3,}/g, '\n\n')
            .trim();
    }

    function prepare(html) {
        var clean = global.SafeHtml ? global.SafeHtml.sanitize(String(html)) : '';
        var doc = new DOMParser().parseFromString(clean, 'text/html');
        absolutise(doc);
        var styles = '';
        Array.prototype.forEach.call(doc.head.querySelectorAll('style'), function (s) { styles += s.outerHTML; });
        return { html: styles + doc.body.innerHTML, text: plainText(doc) };
    }

    // Synchronous copy inside the click: works without the asynchronous
    // clipboard API (also on plain HTTP and in older browsers).
    function copyWithEvent(data) {
        var done = false;
        function onCopy(ev) {
            if (!ev.clipboardData) return;
            ev.clipboardData.setData('text/html', data.html);
            ev.clipboardData.setData('text/plain', data.text);
            ev.preventDefault();
            done = true;
        }
        var helper = document.createElement('textarea');
        helper.value = data.text || ' ';
        helper.setAttribute('readonly', '');
        helper.style.position = 'fixed';
        helper.style.left = '-9999px';
        helper.style.top = '0';
        document.body.appendChild(helper);
        helper.select();
        document.addEventListener('copy', onCopy, true);
        try {
            document.execCommand('copy');
        } catch (e) {
            done = false;
        } finally {
            document.removeEventListener('copy', onCopy, true);
            document.body.removeChild(helper);
        }
        return done;
    }

    function copyWithApi(data) {
        if (!global.isSecureContext || !navigator.clipboard || !global.ClipboardItem) {
            return Promise.reject(new Error('unavailable'));
        }
        return navigator.clipboard.write([new global.ClipboardItem({
            'text/html': new Blob([data.html], { type: 'text/html' }),
            'text/plain': new Blob([data.text], { type: 'text/plain' })
        })]);
    }

    function feedback(button, ok, texts) {
        texts = texts || {};
        if (global.SubSigAlert && typeof global.SubSigAlert.show === 'function') {
            global.SubSigAlert.show(ok ? 'success' : 'error', ok ? (texts.ok || '') : (texts.failed || ''));
        } else if (!ok && texts.failed) {
            global.alert(texts.failed);
        }
        if (!button || !ok) return;
        var icon = button.querySelector('i');
        if (!icon) return;
        var previous = icon.className;
        icon.className = 'fas fa-check';
        setTimeout(function () { icon.className = previous; }, 2000);
    }

    function copySignature(html, button, texts) {
        var data;
        try {
            data = prepare(html);
        } catch (e) {
            feedback(button, false, texts);
            return;
        }
        if (data.html.trim() === '') {
            feedback(button, false, texts);
            return;
        }
        if (copyWithEvent(data)) {
            feedback(button, true, texts);
            return;
        }
        copyWithApi(data).then(function () {
            feedback(button, true, texts);
        }, function () {
            feedback(button, false, texts);
        });
    }

    global.SubSigCopy = { copySignature: copySignature };
})(window);
