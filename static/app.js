(function () {
  function $(selector, root) {
    return (root || document).querySelector(selector);
  }

  function $all(selector, root) {
    return Array.prototype.slice.call((root || document).querySelectorAll(selector));
  }

  function setMode(mode) {
    var modeInput = $("#mode");
    var repoFields = $("#repoFields");
    var urlFields = $("#urlFields");
    if (!modeInput || !repoFields || !urlFields) return;

    modeInput.value = mode;
    repoFields.classList.toggle("hidden", mode !== "repo");
    urlFields.classList.toggle("hidden", mode !== "url");

    $all("[data-mode-switch]").forEach(function (button) {
      var isActive = button.getAttribute("data-mode-switch") === mode;
      button.classList.toggle("active", isActive);
      button.setAttribute("aria-selected", isActive ? "true" : "false");
    });
  }

  function initModeSwitching() {
    $all("[data-mode-switch]").forEach(function (button) {
      button.addEventListener("click", function () {
        setMode(button.getAttribute("data-mode-switch"));
      });
    });
  }

  function initScanForm() {
    var form = $("#scanForm");
    if (!form) return;

    form.addEventListener("submit", function (event) {
      var button = event.submitter || form.querySelector("button[type='submit']");
      if (!button) return;
      button.classList.add("is-loading");
      button.disabled = true;
      var label = button.querySelector("span");
      if (label) label.textContent = button.getAttribute("data-loading-text") || "Scanning";
    });
  }

  function getScanId() {
    var source = $("#reportPage") || $(".fixbar");
    return source ? source.getAttribute("data-scan-id") : "";
  }

  async function fixOne(scanId, index, button) {
    var output = $("#fix-" + index);
    if (!output) return;

    var original = button.textContent;
    button.textContent = "Generating";
    button.disabled = true;

    try {
      var response = await fetch("/fix/" + scanId + "/" + index, { method: "POST" });
      var data = await response.json();
      output.textContent = data.fix || data.error || "No fix was returned.";
      output.classList.remove("hidden");
      button.textContent = data.error ? "Retry fix" : "Fix ready";
    } catch (error) {
      output.textContent = "Could not generate a fix: " + error;
      output.classList.remove("hidden");
      button.textContent = "Retry fix";
    } finally {
      button.disabled = false;
      if (button.textContent === "Generating") button.textContent = original;
    }
  }

  async function fixAll(scanId, button) {
    var output = $("#modalOut");
    if (!output) return;

    var original = button.innerHTML;
    button.textContent = "Generating";
    button.disabled = true;

    try {
      var response = await fetch("/fix-all/" + scanId, { method: "POST" });
      var data = await response.json();
      output.textContent = data.fix_all || data.error || "No remediation was returned.";
      output.classList.remove("hidden");
      output.scrollIntoView({ behavior: "smooth", block: "center" });
    } catch (error) {
      output.textContent = "Error: " + error;
      output.classList.remove("hidden");
    } finally {
      button.innerHTML = original;
      button.disabled = false;
    }
  }

  async function fixAllPR(scanId, button) {
    var output = $("#modalOut");
    if (!output) return;

    var original = button.textContent;
    button.textContent = "Opening PR";
    button.disabled = true;

    try {
      var response = await fetch("/fix-all-pr/" + scanId, { method: "POST" });
      var data = await response.json();
      output.replaceChildren();

      if (data.pr_url) {
        var title = document.createElement("p");
        title.textContent = "Pull request opened:";
        var link = document.createElement("a");
        link.href = data.pr_url;
        link.target = "_blank";
        link.rel = "noopener";
        link.textContent = data.pr_url;
        var applied = document.createElement("pre");
        applied.textContent = "Applied automatically:\n- " + (data.applied || []).join("\n- ") +
          "\n\n" + (data.manual_count || 0) + " item(s) flagged for manual review in the PR.";
        output.append(title, link, applied);
      } else {
        output.textContent = data.error || "Could not open a pull request.";
      }

      output.classList.remove("hidden");
      output.scrollIntoView({ behavior: "smooth", block: "center" });
    } catch (error) {
      output.textContent = "Error: " + error;
      output.classList.remove("hidden");
    } finally {
      button.textContent = original;
      button.disabled = false;
    }
  }

  function initReportActions() {
    var scanId = getScanId();
    if (!scanId) return;

    $all("[data-fix-one]").forEach(function (button) {
      button.addEventListener("click", function () {
        fixOne(scanId, button.getAttribute("data-index"), button);
      });
    });

    var fixAllButton = $("[data-fix-all]");
    if (fixAllButton) {
      fixAllButton.addEventListener("click", function () {
        fixAll(scanId, fixAllButton);
      });
    }

    var fixAllPRButton = $("[data-fix-all-pr]");
    if (fixAllPRButton) {
      fixAllPRButton.addEventListener("click", function () {
        fixAllPR(scanId, fixAllPRButton);
      });
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initModeSwitching();
    initScanForm();
    initReportActions();
  });

  window.setMode = setMode;
  window.fixOne = fixOne;
  window.fixAll = fixAll;
  window.fixAllPR = fixAllPR;
})();
