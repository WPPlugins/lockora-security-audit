( function () {
	'use strict';
	var messages = window.lockoraAdmin || {};

	function copyWithFallback( value ) {
		var temporary = document.createElement( 'textarea' );
		temporary.value = value;
		temporary.setAttribute( 'readonly', '' );
		temporary.style.left = '-9999px';
		temporary.style.position = 'fixed';
		document.body.appendChild( temporary );
		temporary.select();

		var copied = document.execCommand( 'copy' );
		document.body.removeChild( temporary );

		return copied;
	}

	document.addEventListener( 'click', function ( event ) {
		var confirmButton = event.target.closest( '[data-lockora-confirm]' );

		if ( confirmButton && ! window.confirm( confirmButton.getAttribute( 'data-lockora-confirm' ) ) ) {
			event.preventDefault();
			return;
		}

		var copyButton = event.target.closest( '[data-lockora-copy-target]' );

		if ( ! copyButton ) {
			return;
		}

		var source = document.getElementById( copyButton.getAttribute( 'data-lockora-copy-target' ) );
		var status = copyButton.parentNode.querySelector( '[data-lockora-copy-status]' );

		if ( ! source ) {
			return;
		}

		function showStatus( message ) {
			if ( status ) {
				status.textContent = message;
			}
		}

		function finishCopy( copied ) {
			showStatus( copied ? ( messages.copied || 'Copied.' ) : ( messages.copyFailed || 'Copy failed. Select the file list and copy it manually.' ) );
		}

		if ( navigator.clipboard && window.isSecureContext ) {
			navigator.clipboard.writeText( source.value ).then(
				function () {
					finishCopy( true );
				},
				function () {
					finishCopy( copyWithFallback( source.value ) );
				}
			);
			return;
		}

		finishCopy( copyWithFallback( source.value ) );
	} );
}() );
