// CryptedChat service worker — sealed-message alerts (2026-11-26).
//
// Push payloads are ZERO-CONTENT by design: the server sends only
// {"v":1,"kind":"sealed"} — no sender, no conversation id, no preview,
// no message data of any kind ever reaches this worker (the server holds
// ciphertext only and could not include content even if it wanted to).
// The notification text is therefore FIXED: "You have a sealed message"
// (or the Spanish equivalent, by device language). Tapping it opens the
// app root — the notification carries no deep link into any conversation.
self.addEventListener("push", (event) => {
  let body = "You have a sealed message";
  try {
    const lang = (self.navigator && self.navigator.language) || "";
    if (lang.toLowerCase().indexOf("es") === 0) body = "Tienes un mensaje sellado";
  } catch (e) { /* fixed English text stands */ }
  event.waitUntil(self.registration.showNotification("CryptedChat", {
    body: body,
    icon: "/favicon.png",
    badge: "/favicon.png",
    tag: "cryptedchat-sealed",
    data: { url: "/" }
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const url = (event.notification.data && event.notification.data.url) || "/";
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((list) => {
      for (const c of list) {
        if (c.url.indexOf(url) >= 0 && "focus" in c) return c.focus();
      }
      if (self.clients.openWindow) return self.clients.openWindow(url);
    })
  );
});
