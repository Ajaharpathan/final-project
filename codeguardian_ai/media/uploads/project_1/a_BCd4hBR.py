def compute_fee(amount):
    tax = amount * 0.18
    gateway = amount * 0.02
    total = amount + tax + gateway
    return round(total, 2)
