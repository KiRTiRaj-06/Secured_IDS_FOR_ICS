const labSession = (() => {
    const form = document.getElementById('sign-in');
    const password = document.getElementById('sign-in-password');
    const message = document.getElementById('sign-in-message');
    const content = document.getElementById('demo-content');
    const signOut = document.getElementById('sign-out');
    let role = null;

    function display(nextRole) {
        role = nextRole;
        form.hidden = !!role;
        content.hidden = !role;
        signOut.hidden = !role;
        signOut.textContent = role ? 'Sign out · ' + role : 'Sign out';
        document.dispatchEvent(new Event('lab-session'));
    }

    async function request(path, body) {
        const options = { cache: 'no-store', signal: AbortSignal.timeout(6500) };
        if (body !== undefined) {
            options.method = 'POST';
            options.headers = { 'Content-Type': 'application/json' };
            options.body = JSON.stringify(body);
        }
        const response = await fetch(path, options);
        if (response.status === 401 && path !== '/api/login') display(null);
        if (!response.ok) {
            const error = await response.json().catch(() => ({}));
            throw Error(error.error || 'Lab service unavailable. Try again.');
        }
        return response.json();
    }

    form.addEventListener('submit', async event => {
        event.preventDefault();
        const button = form.querySelector('button');
        button.disabled = true;
        message.textContent = '';
        try {
            const session = await request('/api/login', {
                role: document.getElementById('sign-in-role').value,
                password: password.value,
            });
            display(session.role);
        } catch (error) {
            message.textContent = error.message;
            password.focus();
        } finally {
            password.value = '';
            button.disabled = false;
        }
    });

    signOut.addEventListener('click', async () => {
        signOut.disabled = true;
        try {
            await request('/api/logout', {});
            location.reload();
        } catch {
            signOut.textContent = 'Sign-out failed · retry';
            signOut.disabled = false;
        }
    });

    const ready = request('/api/session').then(session => display(session.role)).catch(() => display(null));
    return { ready, request, get role() { return role; } };
})();
