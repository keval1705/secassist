// Execution console: two-pane viewer for Kali command jobs (vanilla DOM, no deps).
// Security: stdout/stderr/command strings are untrusted — only ever set via textContent.
(function () {
  'use strict';

  // status text drives the chip class (chip-running, chip-failed, chip-timed_out, ...)
  function makeChip(status) {
    var chip = document.createElement('span');
    chip.className = 'chip chip-' + status;
    chip.textContent = status;
    return chip;
  }

  // One job button in the left list; clicking re-renders with that job selected.
  function makeRow(job, isActive, container, jobs, onCancel) {
    var btn = document.createElement('button');
    btn.className = 'exec-row' + (isActive ? ' exec-row-active' : '');

    var status = job.execution_status || 'queued';
    btn.appendChild(makeChip(status));

    var tool = document.createElement('span');
    tool.className = 'exec-row-tool';
    tool.textContent = job.tool_name || '';
    btn.appendChild(tool);

    var sum = document.createElement('span');
    sum.className = 'exec-row-sum';
    sum.textContent = job.command_summary || '';
    btn.appendChild(sum);

    btn.addEventListener('click', function () {
      render({ container: container, jobs: jobs, onCancel: onCancel, selectedId: job.job_id });
    });

    return btn;
  }

  // A single key/value row in the Overview/Audit panes.
  function makeKv(key, value) {
    var row = document.createElement('div');
    row.className = 'kv';

    var k = document.createElement('span');
    k.className = 'k';
    k.textContent = key;
    row.appendChild(k);

    var isEmpty = value === null || value === undefined || value === '';
    var v = document.createElement('span');
    v.className = 'v';
    v.textContent = isEmpty ? '—' : String(value);
    row.appendChild(v);

    return row;
  }

  // Fill the pane for the active tab; re-called on every tab switch.
  function renderDetail(job, activeTab, paneEl, onCancel) {
    paneEl.replaceChildren();

    if (activeTab === 'Stdout') {
      var outPre = document.createElement('pre');
      outPre.className = 'exec-out';
      outPre.textContent = job.stdout ? job.stdout : '(no stdout)';
      paneEl.appendChild(outPre);
    } else if (activeTab === 'Stderr') {
      var errPre = document.createElement('pre');
      errPre.className = 'exec-out';
      errPre.textContent = job.stderr ? job.stderr : '(no stderr)';
      paneEl.appendChild(errPre);
    } else if (activeTab === 'Audit') {
      paneEl.appendChild(makeKv('Approval', job.approval_status));
      paneEl.appendChild(makeKv('Risk', job.risk_level));

      var errors = job.errors || [];
      if (errors.length === 0) {
        var none = document.createElement('div');
        none.className = 'activity-row';
        none.textContent = '(no audit notes)';
        paneEl.appendChild(none);
      } else {
        errors.forEach(function (entry) {
          var entryRow = document.createElement('div');
          entryRow.className = 'activity-row';
          entryRow.textContent = typeof entry === 'string' ? entry : JSON.stringify(entry);
          paneEl.appendChild(entryRow);
        });
      }
    } else {
      // Overview (default tab)
      paneEl.appendChild(makeKv('Tool', job.tool_name));
      paneEl.appendChild(makeKv('Target', job.target));
      paneEl.appendChild(makeKv('Risk', job.risk_level));
      paneEl.appendChild(makeKv('Status', job.execution_status));
      paneEl.appendChild(makeKv('Approval', job.approval_status));
      paneEl.appendChild(makeKv('Started', job.start_time));
      paneEl.appendChild(makeKv('Ended', job.end_time));
      paneEl.appendChild(makeKv('Exit code', job.exit_code));
      paneEl.appendChild(makeKv('Command', job.command_summary));
    }

    // Running jobs can be cancelled from any tab.
    if (job.execution_status === 'running') {
      var cancelBtn = document.createElement('button');
      cancelBtn.className = 'btn btn-danger exec-cancel';
      cancelBtn.textContent = 'Cancel';
      cancelBtn.addEventListener('click', function () {
        if (typeof onCancel === 'function') {
          onCancel(job.job_id);
        }
      });
      paneEl.appendChild(cancelBtn);
    }
  }

  function render(opts) {
    var container = opts.container;
    var jobs = opts.jobs || [];
    var onCancel = opts.onCancel;
    var selectedId = opts.selectedId;

    container.replaceChildren();

    var root = document.createElement('div');
    root.className = 'exec-console';

    var list = document.createElement('div');
    list.className = 'exec-list';
    root.appendChild(list);

    // Empty state: left list only, no detail pane.
    if (jobs.length === 0) {
      var empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = 'No executions yet. Approved Kali commands are tracked here.';
      list.appendChild(empty);
      container.appendChild(root);
      return;
    }

    // Resolve selected job (default to first/most-recent).
    var selectedJob = null;
    for (var i = 0; i < jobs.length; i++) {
      if (jobs[i].job_id === selectedId) {
        selectedJob = jobs[i];
        break;
      }
    }
    if (!selectedJob) {
      selectedJob = jobs[0];
    }

    jobs.forEach(function (job) {
      var isActive = job.job_id === selectedJob.job_id;
      list.appendChild(makeRow(job, isActive, container, jobs, onCancel));
    });

    var detail = document.createElement('div');
    detail.className = 'exec-detail';
    root.appendChild(detail);

    var tabBar = document.createElement('div');
    tabBar.className = 'exec-tabs';
    detail.appendChild(tabBar);

    var pane = document.createElement('div');
    pane.className = 'exec-tabpane';

    var tabNames = ['Overview', 'Stdout', 'Stderr', 'Audit'];
    var activeTab = 'Overview';
    var tabEls = [];

    tabNames.forEach(function (name) {
      var tab = document.createElement('button');
      tab.className = 'exec-tab' + (name === activeTab ? ' exec-tab-active' : '');
      tab.textContent = name;
      tab.addEventListener('click', function () {
        tabEls.forEach(function (other) {
          other.classList.remove('exec-tab-active');
        });
        tab.classList.add('exec-tab-active');
        renderDetail(selectedJob, name, pane, onCancel);
      });
      tabBar.appendChild(tab);
      tabEls.push(tab);
    });

    detail.appendChild(pane);
    renderDetail(selectedJob, activeTab, pane, onCancel);

    container.appendChild(root);
  }

  window.ExecConsole = { render: render };
}());
