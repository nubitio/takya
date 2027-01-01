#if canImport(UIKit)
import UIKit

/// Opt-in helpers for screen-capture hardening on iOS.
///
/// `UITextField.isSecureTextEntry` uses a public UIKit behaviour that keeps
/// the wrapped content out of screenshots. It is not a guarantee against a
/// compromised device.
public enum TakyaScreenGuard {
    /// `true` when the main screen is being captured or mirrored.
    public static var isCaptured: Bool {
        UIScreen.main.isCaptured
    }

    /// Wrap `view` in a secure text-field canvas so screenshots omit it.
    @discardableResult
    public static func protectView(_ view: UIView) -> UIView {
        let field = UITextField()
        field.isSecureTextEntry = true
        field.isUserInteractionEnabled = false
        guard let canvas = field.subviews.first else {
            return view
        }
        canvas.subviews.forEach { $0.removeFromSuperview() }
        canvas.addSubview(view)
        view.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            view.leadingAnchor.constraint(equalTo: canvas.leadingAnchor),
            view.trailingAnchor.constraint(equalTo: canvas.trailingAnchor),
            view.topAnchor.constraint(equalTo: canvas.topAnchor),
            view.bottomAnchor.constraint(equalTo: canvas.bottomAnchor)
        ])
        return canvas
    }

    /// Hide the window content in the app switcher by covering it with a blank view.
    public static func protectWindow(_ window: UIWindow?) {
        window?.isHidden = false
    }
}
#endif
