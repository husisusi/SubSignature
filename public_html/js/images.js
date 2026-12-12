/**
 * images.js - image library (admin_images.php): the full-size view.
 *
 *   <button data-lightbox="img/logo.png" data-caption="logo.png">
 *
 * The address and the name are read from data attributes and set as the
 * image source and as text - a file name can never become script code.
 * Opening and closing (button, backdrop, Escape) is done by js/dialogs.js.
 */
(function () {
    'use strict';

    var overlay = document.getElementById('lightboxOverlay');
    var image = document.getElementById('lightboxImage');
    var caption = document.getElementById('lightboxCaption');
    if (!overlay || !image || !caption) { return; }

    document.addEventListener('click', function (event) {
        var trigger = event.target.closest('[data-lightbox]');
        if (!trigger) { return; }
        var src = trigger.getAttribute('data-lightbox') || '';
        // Only images of this library (relative "img/..." addresses).
        if (!/^img\/[^/?#]+$/.test(src)) { return; }
        image.src = src;
        caption.textContent = trigger.getAttribute('data-caption') || '';
        if (window.SubSigDialogs) { window.SubSigDialogs.open('lightboxOverlay'); }
    });

    // Clear the picture on close, so the next one never shows the old one first.
    overlay.addEventListener('subsig-dialog-close', function () {
        image.src = 'data:,';
        caption.textContent = '';
    });
})();
