// Sequential workflow builder view — pick ordered steps, reorder, run the chain.
(function () {
  "use strict";

  // Small severity chip for a step's risk level.
  function createRiskChip(risk) {
    const level = risk || "low";
    const chip = document.createElement("span");
    chip.className = "chip risk-" + level;
    chip.textContent = level;
    return chip;
  }

  function render(options) {
    const container = options?.container;
    const templates = options?.templates || [];
    const onRun = options?.onRun;

    container.replaceChildren();

    // Mutable closure state: the chosen steps in order.
    const steps = [];

    // Header
    const header = document.createElement("div");
    header.className = "dash-header";
    const title = document.createElement("h1");
    title.textContent = "Workflow";
    const sub = document.createElement("p");
    sub.className = "dash-sub";
    sub.textContent = "Build an ordered assessment chain. High-risk steps pause for approval when run.";
    header.appendChild(title);
    header.appendChild(sub);
    container.appendChild(header);

    // Target input
    const targetInput = document.createElement("input");
    targetInput.className = "wf-target";
    targetInput.placeholder = "target host or URL (e.g. http://testsite.com)";
    container.appendChild(targetInput);

    // Palette section
    const paletteSection = document.createElement("div");
    paletteSection.className = "dash-section";
    const paletteHeading = document.createElement("h2");
    paletteHeading.textContent = "Add steps";
    const palette = document.createElement("div");
    palette.className = "wf-palette";
    paletteSection.appendChild(paletteHeading);
    paletteSection.appendChild(palette);
    container.appendChild(paletteSection);

    // Sequence section
    const seqSection = document.createElement("div");
    seqSection.className = "dash-section";
    const seqHeading = document.createElement("h2");
    seqHeading.textContent = "Sequence";
    const seq = document.createElement("div");
    seq.className = "wf-seq";
    seqSection.appendChild(seqHeading);
    seqSection.appendChild(seq);
    container.appendChild(seqSection);

    // Actions
    const actions = document.createElement("div");
    actions.className = "wf-actions";
    const runBtn = document.createElement("button");
    runBtn.className = "btn btn-primary";
    runBtn.textContent = "Run workflow";
    const clearBtn = document.createElement("button");
    clearBtn.className = "btn";
    clearBtn.textContent = "Clear";
    actions.appendChild(runBtn);
    actions.appendChild(clearBtn);
    container.appendChild(actions);

    // Enable Run only with at least one step and a non-empty target.
    function updateRunState() {
      const hasTarget = targetInput.value.trim().length > 0;
      runBtn.disabled = steps.length === 0 || !hasTarget;
    }

    // Move a step to a new index, clamped to bounds.
    function moveStep(from, to) {
      if (to < 0 || to >= steps.length) {
        return;
      }
      const moved = steps[from];
      steps.splice(from, 1);
      steps.splice(to, 0, moved);
      renderSequence();
    }

    // Build a single step row.
    function buildStepRow(step, index) {
      const row = document.createElement("div");
      row.className = "wf-step";

      const position = document.createElement("span");
      position.textContent = index + 1 + ".";

      const label = document.createElement("span");
      label.textContent = step?.label || "";

      const tool = document.createElement("span");
      tool.textContent = step?.tool || "";

      const riskWrap = document.createElement("span");
      riskWrap.className = "wf-step-risk";
      riskWrap.appendChild(createRiskChip(step?.risk));

      const upBtn = document.createElement("button");
      upBtn.className = "btn";
      upBtn.textContent = "↑";
      upBtn.disabled = index === 0;
      upBtn.addEventListener("click", function () {
        moveStep(index, index - 1);
      });

      const downBtn = document.createElement("button");
      downBtn.className = "btn";
      downBtn.textContent = "↓";
      downBtn.disabled = index === steps.length - 1;
      downBtn.addEventListener("click", function () {
        moveStep(index, index + 1);
      });

      const removeBtn = document.createElement("button");
      removeBtn.className = "btn";
      removeBtn.textContent = "✕";
      removeBtn.addEventListener("click", function () {
        steps.splice(index, 1);
        renderSequence();
      });

      row.appendChild(position);
      row.appendChild(label);
      row.appendChild(tool);
      row.appendChild(riskWrap);
      row.appendChild(upBtn);
      row.appendChild(downBtn);
      row.appendChild(removeBtn);
      return row;
    }

    // Re-render just the sequence list and the run state.
    function renderSequence() {
      seq.replaceChildren();

      if (steps.length === 0) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent = "No steps yet — add from the palette above.";
        seq.appendChild(empty);
        updateRunState();
        return;
      }

      steps.forEach(function (step, index) {
        seq.appendChild(buildStepRow(step, index));
      });
      updateRunState();
    }

    // Palette chips: one per template, click appends to the sequence.
    templates.forEach(function (tpl) {
      const chip = document.createElement("button");
      chip.className = "wf-chip";
      const label = document.createElement("span");
      label.textContent = tpl?.label || "";
      chip.appendChild(label);
      chip.appendChild(createRiskChip(tpl?.risk));
      chip.addEventListener("click", function () {
        steps.push(tpl);
        renderSequence();
      });
      palette.appendChild(chip);
    });

    runBtn.addEventListener("click", function () {
      if (runBtn.disabled) {
        return;
      }
      if (typeof onRun === "function") {
        onRun({ target: targetInput.value.trim(), steps: steps.slice() });
      }
    });

    clearBtn.addEventListener("click", function () {
      steps.length = 0;
      renderSequence();
    });

    targetInput.addEventListener("input", updateRunState);

    renderSequence();
  }

  window.WorkflowView = { render };
})();
