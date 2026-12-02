/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import {
  type CreationOptional,
  type InferAttributes,
  type InferCreationAttributes,
  Model,
  DataTypes,
  type Sequelize
} from 'sequelize'

class Wishlist extends Model<
InferAttributes<Wishlist>,
InferCreationAttributes<Wishlist>
> {
  declare id: CreationOptional<number>
  declare UserId: number
  declare ProductId: number
}

const WishlistModelInit = (sequelize: Sequelize) => {
  Wishlist.init(
    {
      id: {
        type: DataTypes.INTEGER,
        primaryKey: true,
        autoIncrement: true
      },
      UserId: {
        type: DataTypes.INTEGER,
        allowNull: false,
        unique: 'wishlistUserProduct'
      },
      ProductId: {
        type: DataTypes.INTEGER,
        allowNull: false,
        unique: 'wishlistUserProduct'
      }
    },
    {
      tableName: 'Wishlists',
      sequelize
    }
  )
}

export { Wishlist as WishlistModel, WishlistModelInit }
