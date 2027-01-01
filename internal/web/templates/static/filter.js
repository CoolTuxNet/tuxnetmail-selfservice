(function () {
  'use strict';

  function initFilterSection(section) {
    var form = section.querySelector('[data-filter-form]');
    var input = section.querySelector('[data-filter-input]');
    if (!form || !input) {
      return;
    }

    var resetBtn = section.querySelector('[data-filter-reset]');
    var tableWrap = section.querySelector('[data-filter-table-wrap]');
    var rows = tableWrap ? Array.prototype.slice.call(tableWrap.querySelectorAll('tbody tr[data-filter-text]')) : [];
    var badge = section.querySelector('[data-filter-badge]');
    var emptyEl = section.querySelector('[data-filter-empty]');
    var defaultEmptyEl = section.querySelector('[data-filter-default-empty]');

    var baseUrl = form.getAttribute('data-base-url') || window.location.pathname;
    var serverFiltered = form.getAttribute('data-server-filtered') === 'true';
    var badgeMode = badge ? badge.getAttribute('data-filter-badge') : '';
    var totalCount = badge ? parseInt(badge.getAttribute('data-total') || String(rows.length), 10) : rows.length;
    if (isNaN(totalCount)) {
      totalCount = rows.length;
    }
    var emptyTemplate = emptyEl ? (emptyEl.getAttribute('data-empty-template') || '') : '';

    var rowTexts = rows.map(function (row) {
      return (row.getAttribute('data-filter-text') || '').toLowerCase();
    });

    function clearFilter() {
      if (serverFiltered) {
        window.location.assign(baseUrl);
        return;
      }
      input.value = '';
      applyFilter();
      input.focus();
    }

    function applyFilter() {
      var trimmed = input.value.trim();

      // If the page was rendered with a server-side ?q= subset and the user
      // clears the field completely, reload the unfiltered section so all rows
      // become available for local real-time filtering.
      if (serverFiltered && trimmed === '') {
        window.location.assign(baseUrl);
        return;
      }

      var tokens = trimmed === '' ? [] : trimmed.toLowerCase().split(/\s+/).filter(Boolean);
      var visible = 0;

      for (var i = 0; i < rows.length; i++) {
        var matched = true;
        for (var j = 0; j < tokens.length; j++) {
          if (rowTexts[i].indexOf(tokens[j]) === -1) {
            matched = false;
            break;
          }
        }
        rows[i].hidden = !matched;
        if (matched) {
          visible++;
        }
      }

      if (tableWrap) {
        tableWrap.hidden = visible === 0;
      }

      if (defaultEmptyEl) {
        defaultEmptyEl.hidden = trimmed !== '' || rows.length > 0;
      }

      if (emptyEl) {
        if (trimmed !== '' && visible === 0) {
          emptyEl.textContent = emptyTemplate.replace('%s', function () {
            return trimmed;
          });
          emptyEl.hidden = false;
        } else {
          emptyEl.hidden = true;
        }
      }

      if (badge) {
        if (badgeMode === 'secondary') {
          if (trimmed !== '') {
            badge.textContent = visible + ' / ' + totalCount;
            badge.hidden = false;
          } else {
            badge.hidden = true;
          }
        } else if (badgeMode === 'primary') {
          if (trimmed !== '') {
            badge.textContent = visible + ' / ' + totalCount;
            badge.classList.add('count-badge-active');
          } else {
            badge.textContent = String(totalCount);
            badge.classList.remove('count-badge-active');
          }
        }
      }

      if (resetBtn) {
        resetBtn.hidden = trimmed === '';
      }
    }

    input.addEventListener('input', applyFilter);

    input.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && input.value !== '') {
        event.preventDefault();
        clearFilter();
      }
    });

    if (resetBtn) {
      resetBtn.addEventListener('click', function () {
        clearFilter();
      });
    }

    form.addEventListener('submit', function (event) {
      if (!serverFiltered) {
        event.preventDefault();
        applyFilter();
      }
    });

    if (!serverFiltered && input.value.trim() !== '') {
      applyFilter();
    }
  }

  var sections = document.querySelectorAll('[data-realtime-filter]');
  for (var i = 0; i < sections.length; i++) {
    initFilterSection(sections[i]);
  }
})();
