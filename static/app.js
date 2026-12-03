document.addEventListener("DOMContentLoaded", function () {
  var form = document.querySelector("form[data-verify-form]");
  if (!form) {
    return;
  }

  form.addEventListener("submit", function () {
    var button = form.querySelector("button[type='submit']");
    var progress = form.querySelector(".verify-progress");

    if (button) {
      button.disabled = true;
      button.textContent = "Verifying serials…";
    }
    if (progress) {
      progress.hidden = false;
    }
  });
});
