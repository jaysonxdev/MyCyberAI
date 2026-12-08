"use strict";
(() => {
  const el = id => document.getElementById(id);
  let task = null, confusion = 0, generation = 0;
  async function api(path, body) {
    const response = await fetch(path, body === undefined ? {} : {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    const value = await response.json();
    if (!response.ok) throw new Error(value.detail || "Request refused; no success recorded");
    return value;
  }
  function action(id, fn) {
    el(id).onclick = async () => {
      el(id).disabled = true; el("error").textContent = "";
      try { await fn(); } catch (error) { el("error").textContent = error.message; }
      finally { el(id).disabled = false; }
    };
  }
  async function learn() {
    const current = ++generation, name = el("package").value;
    const value = await api("/api/kali-learning/tools/" + encodeURIComponent(name) + "?confusion=" + confusion);
    if (current !== generation || name !== el("package").value) return;
    el("lesson").textContent = value.lesson.explanation;
    el("profiles").replaceChildren(...value.profiles.map(profile => {
      const option = document.createElement("option"); option.value = profile.id;
      option.textContent = profile.id + " [" + profile.risk + "]"; return option;
    }));
  }
  action("learn", async () => { confusion = 0; await learn(); });
  action("simplify", async () => { confusion = Math.min(3, confusion + 1); await learn(); });
  action("propose", async () => {
    const profile = el("profiles").value;
    const value = await api("/api/kali-learning/proposals", {profile_id:profile,scope:{kind:profile.startsWith("simulation.") ? "synthetic_fixture" : "local_lab_unverified",id:"local-demo"}});
    task = value.id; el("ticket").value = ""; el("proposal").textContent = JSON.stringify(value, null, 2); el("result").textContent = "";
  });
  const requireTask = () => { if (!task) throw new Error("Review a proposal first"); return "/api/kali-learning/tasks/" + task; };
  action("start", async () => { const value = await api(requireTask()+"/start", {ticket:JSON.parse(el("ticket").value)}); el("ticket").value=""; el("result").textContent=JSON.stringify(value,null,2); });
  action("refresh", async () => { el("result").textContent=JSON.stringify(await api(requireTask()),null,2); });
  action("cancel", async () => { el("result").textContent=JSON.stringify(await api(requireTask()+"/cancel",{}),null,2); });
  action("stop", async () => { el("result").textContent=JSON.stringify(await api("/api/kali-learning/emergency-stop",{}),null,2); });
})();
