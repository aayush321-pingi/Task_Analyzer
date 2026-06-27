// Service Worker for Taskverse push notifications
// Handles push events and notifications

self.addEventListener('install', event => {
  console.log('Service Worker installing...');
  self.skipWaiting();
});

self.addEventListener('activate', event => {
  console.log('Service Worker activating...');
  event.waitUntil(clients.claim());
});

self.addEventListener('push', event => {
  console.log('Push received:', event);
  
  let data = {};
  if (event.data) {
    try {
      data = event.data.json();
    } catch (e) {
      data = { title: 'Taskverse', body: event.data.text() };
    }
  }

  const title = data.title || 'Taskverse';
  const options = {
    body: data.body || 'You have a new notification',
    icon: '/logo.png',
    badge: '/badge.png',
    vibrate: [200, 100, 200],
    tag: data.tag || 'taskverse-notification',
    requireInteraction: false,
    data: data
  };

  // Add audio notification if available
  if (data.audio_url) {
    options.sound = data.audio_url;
  }

  // If there's TTS text and audio URL, try to play it
  if (data.tts_text && data.audio_url) {
    // Play audio in the background
    event.waitUntil(
      fetch(data.audio_url)
        .then(response => response.blob())
        .then(blob => {
          // Audio context will be handled by the client when it opens
          return self.registration.showNotification(title, options);
        })
        .catch(() => self.registration.showNotification(title, options))
    );
  } else {
    event.waitUntil(self.registration.showNotification(title, options));
  }
});

self.addEventListener('notificationclick', event => {
  console.log('Notification clicked:', event);
  event.notification.close();

  const data = event.notification.data || {};
  const urlToOpen = new URL('/?notification=1', self.location.origin).href;

  event.waitUntil(
    clients.matchAll({
      type: 'window',
      includeUncontrolled: true
    }).then(clientList => {
      // Check if there's already a window open
      for (let i = 0; i < clientList.length; i++) {
        const client = clientList[i];
        if (client.url === urlToOpen && 'focus' in client) {
          // Window already open, focus it and send message
          client.focus();
          if (data.tts_text) {
            client.postMessage({ action: 'play_tts', text: data.tts_text, audio_url: data.audio_url });
          }
          return;
        }
      }
      // No window open, open new one
      if (clients.openWindow) {
        return clients.openWindow(urlToOpen).then(client => {
          if (client && data.tts_text) {
            client.postMessage({ action: 'play_tts', text: data.tts_text, audio_url: data.audio_url });
          }
        });
      }
    })
  );
});

self.addEventListener('notificationclose', event => {
  console.log('Notification closed');
});

// Handle messages from clients
self.addEventListener('message', event => {
  console.log('Message received in SW:', event.data);
  
  if (event.data && event.data.action === 'play_audio') {
    // Could handle audio playback here if needed
  }
});
