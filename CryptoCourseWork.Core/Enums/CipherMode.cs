namespace CryptoCourseWork.Core.Enums;

/// <summary>
/// Режимы шифрования блочных шифров (NIST SP 800-38A + доп. варианты)
/// </summary>
public enum CipherMode
{
    /// <summary>
    /// Electronic Codebook - каждый блок независимо
    /// </summary>
    ECB,

    /// <summary>
    /// Cipher Block Chaining - сцепление блоков через XOR с прошлым шифротекстом
    /// </summary>
    CBC,

    /// <summary>
    /// Propagating Cipher Block Chaining - распространяющееся сцепление
    /// </summary>
    PCBC,

    /// <summary>
    /// Cipher Feedback - обратная связь по шифротексту
    /// </summary>
    CFB,

    /// <summary>
    /// Output Feedback - обратная связь по выходу (автономный генератор гаммы)
    /// </summary>
    OFB,

    /// <summary>
    /// Counter - режим счётчика (IV + i) с полным параллелизмом
    /// </summary>
    CTR,

    /// <summary>
    /// Random Delta - режим со случайным шагом дельты
    /// </summary>
    RandomDelta
}
