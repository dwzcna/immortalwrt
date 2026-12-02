'use strict';
'require baseclass';
'require fs';
'require ui';

async function job(...args) {
	const res = await fs.exec('/usr/sbin/xr1710g-delta-apply', args);
	if (res.code !== 0)
		throw new Error(res.stderr?.trim() || res.stdout?.trim() || _('Delta verification failed'));
	return (res.stdout || '').trim();
}

function showError(err) {
	ui.showModal(_('Delta upgrade'), [
		E('p', { 'class': 'alert-message danger' }, [
			_('Delta verification failed, no firmware image was written:'), E('br'), err.message
		]),
		E('div', { 'class': 'right' }, E('button', {
			'class': 'btn', 'click': ui.hideModal
		}, _('Dismiss')))
	]);
}

return baseclass.extend({
	async verify(view, storage_size, has_rootfs_data, ev) {
		const btn = ev.target;
		const upload = await ui.uploadFile('/tmp/firmware.delta', btn.firstChild);
		btn.firstChild.data = _('Verifying delta…');
		const progress = E('p', { 'class': 'spinning' },
			_('Extracting the flashed firmware and applying the delta patch. This can take a few minutes.'));
		ui.showModal(_('Verifying delta…'), [ progress ]);

		try {
			const id = await job('--start', upload.sha256sum);
			let fields;
			for (;;) {
				const reply = await job('--poll', id);
				const lines = reply.split(/\n/);
				if (lines[0] !== 'status=running') {
					fields = {};
					for (const line of lines) {
						const m = line.match(/^(\w+)=(.*)$/);
						if (m) fields[m[1]] = m[2];
					}
					if (fields.status !== 'ok' || fields.target_ok !== '1' || fields.base_ok !== '1')
						throw new Error(fields.error || reply || _('unknown error'));
					break;
				}
				if (lines[1]) progress.textContent = _(lines[1]);
				await new Promise(resolve => window.setTimeout(resolve, 2000));
			}

			ui.showModal(_('Delta upgrade'), [
				E('p', _('All checksums verified. Press "Confirm verification" to proceed to the firmware flash dialog.')),
				E('ul', {}, [
					E('li', {}, '%s: %s'.format(_('Extracted SHA256'), fields.extracted_sha256)),
					E('li', {}, '%s: %s'.format(_('Delta SHA256'), fields.delta_sha256)),
					E('li', {}, '%s: %s'.format(_('Output SHA256'), fields.output_sha256))
				]),
				E('div', { 'class': 'right' }, [
					E('button', { 'class': 'btn', 'click': ui.createHandlerFn(view, () =>
						job('--discard', id).then(ui.hideModal).catch(showError)) }, _('Cancel')),
					' ',
					E('button', { 'class': 'btn cbi-button-action important', 'click': ui.createHandlerFn(view, async () => {
						try {
							await job('--stage', id);
							return await view.validateAndFlash(storage_size, has_rootfs_data, btn,
								_('Validate delta...'), { sha256sum: fields.output_sha256, size: +fields.output_size });
						}
						catch (err) {
							showError(err);
						}
					}) }, _('Confirm verification'))
				])
			]);
		}
		catch (err) {
			showError(err);
		}
		finally {
			btn.firstChild.data = _('Validate delta...');
		}
	}
});
