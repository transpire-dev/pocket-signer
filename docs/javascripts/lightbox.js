// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0
// Progressive-enhancement fallbacks for declarative <dialog> Invoker Commands
// (`commandfor`/`command`) and `closedby="any"` light-dismiss.

(() => {
  if (!("commandForElement" in HTMLButtonElement.prototype)) {
    document.addEventListener("click", (event) => {
      const button = event.target.closest("button[commandfor][command]");
      if (!button) return;
      const target = document.getElementById(button.getAttribute("commandfor"));
      if (!(target instanceof HTMLDialogElement)) return;
      const command = button.getAttribute("command");
      if (command === "show-modal" && !target.open) {
        target.showModal();
      } else if (command === "close" && target.open) {
        target.close();
      }
    });
  }

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    document.addEventListener("click", (event) => {
      const dialog = event.target;
      if (!(dialog instanceof HTMLDialogElement) || !dialog.open) return;
      if (dialog.getAttribute("closedby") !== "any") return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) {
        dialog.close();
      }
    });
  }
})();
