// Выполняется внутри каждой страницы до её скриптов. Если включено «Отключить ключи доступа»,
// страница не видит WebAuthn: окно безопасности Windows при входе не появляется.
const { webFrame } = require('electron');

if (process.argv.includes('--orbis-nopk=1')) {
  try {
    webFrame.executeJavaScript(`(function () {
      try { Object.defineProperty(window, 'PublicKeyCredential', { value: undefined, configurable: true, writable: true }); } catch (e) {}
      try {
        var cr = navigator.credentials;
        if (cr) {
          var reject = function () { return Promise.reject(new DOMException('The operation is not allowed.', 'NotAllowedError')); };
          var og = cr.get ? cr.get.bind(cr) : null;
          var oc = cr.create ? cr.create.bind(cr) : null;
          cr.get = function (o) { return (o && o.publicKey) ? reject() : (og ? og(o) : reject()); };
          cr.create = function (o) { return (o && o.publicKey) ? reject() : (oc ? oc(o) : reject()); };
        }
      } catch (e) {}
    })();`);
  } catch (e) { /* ignore */ }
}
